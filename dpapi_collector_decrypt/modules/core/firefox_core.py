import sqlite3
import struct
import json
from pathlib import Path
from binascii import unhexlify
from hashlib import sha1, pbkdf2_hmac
import hmac
from base64 import b64decode
from pyasn1.codec.der import decoder
from Cryptodome.Cipher import DES3, AES
from Cryptodome.Util.number import long_to_bytes
from Cryptodome.Util.Padding import unpad

asn1Types = {0x30: 'SEQUENCE', 4: 'OCTETSTRING', 6: 'OBJECTIDENTIFIER', 2: 'INTEGER', 5: 'NULL'}
oidValues = {
    b'2a864886f70d010c050103': '1.2.840.113549.1.12.5.1.3 pbeWithSha1AndTripleDES-CBC',
    b'2a864886f70d0307': '1.2.840.113549.3.7 des-ede3-cbc',
    b'2a864886f70d010101': '1.2.840.113549.1.1.1 pkcs-1',
    b'2a864886f70d01050d': '1.2.840.113549.1.5.13 pkcs5 pbes2',
    b'2a864886f70d01050c': '1.2.840.113549.1.5.12 pkcs5 PBKDF2',
    b'2a864886f70d0209': '1.2.840.113549.2.9 hmacWithSHA256',
    b'60864801650304012a': '2.16.840.1.101.3.4.1.42 aes256-CBC',
}

CKA_ID = unhexlify('f8000000000000000000000000000001')
PBE_AES = '1.2.840.113549.1.5.13'
PBE_3DES = '1.2.840.113549.1.12.5.1.3'


def _getShortLE(d, a):
    return struct.unpack('<H', d[a:a+2])[0]


def _getLongBE(d, a):
    return struct.unpack('>L', d[a:a+4])[0]


def _readBsddb(name):
    f = open(name, 'rb')
    header = f.read(4 * 15)
    magic = _getLongBE(header, 0)
    if magic != 0x61561:
        return {}
    version = _getLongBE(header, 4)
    if version != 2:
        return {}
    pagesize = _getLongBE(header, 12)
    nkeys = _getLongBE(header, 0x38)
    readkeys = 0
    page = 1
    db1 = []
    while readkeys < nkeys:
        f.seek(pagesize * page)
        offsets = f.read((nkeys + 1) * 4 + 2)
        offsetVals = []
        i = 0
        nval = 0
        val = 1
        keys = 0
        while nval != val:
            keys += 1
            key = _getShortLE(offsets, 2 + i)
            val = _getShortLE(offsets, 4 + i)
            nval = _getShortLE(offsets, 8 + i)
            offsetVals.append(key + pagesize * page)
            offsetVals.append(val + pagesize * page)
            readkeys += 1
            i += 4
        offsetVals.append(pagesize * (page + 1))
        valKey = sorted(offsetVals)
        for i in range(keys * 2):
            f.seek(valKey[i])
            data = f.read(valKey[i + 1] - valKey[i])
            db1.append(data)
        page += 1
    f.close()
    db = {}
    for i in range(0, len(db1), 2):
        db[db1[i + 1]] = db1[i]
    return db


def _decryptMoz3DES(globalSalt, masterPassword, entrySalt, encryptedData):
    hp = sha1(globalSalt + masterPassword).digest()
    pes = entrySalt + b'\x00' * (20 - len(entrySalt))
    chp = sha1(hp + entrySalt).digest()
    k1 = hmac.new(chp, pes + entrySalt, sha1).digest()
    tk = hmac.new(chp, pes, sha1).digest()
    k2 = hmac.new(chp, tk + entrySalt, sha1).digest()
    k = k1 + k2
    iv = k[-8:]
    key = k[:24]
    return DES3.new(key, DES3.MODE_CBC, iv).decrypt(encryptedData)


def _decodeLoginData(data):
    asn1data = decoder.decode(b64decode(data))
    key_id = asn1data[0][0].asOctets()
    iv = asn1data[0][1][1].asOctets()
    ciphertext = asn1data[0][2].asOctets()
    return key_id, iv, ciphertext


def _decrypt_cbc(key, algo, iv, ciphertext):
    """Decrypt one login entry.

    key4.db uses PBES2/AES-256 (PBE_AES: 16-byte IV, 16-byte blocks);
    key3.db uses PBE-SHA1-3DES (PBE_3DES: 8-byte IV, 8-byte blocks).
    Only one branch runs, depending on the profile's key database.
    """
    if algo == PBE_AES:
        cipher = AES.new(key, AES.MODE_CBC, iv)
        return unpad(cipher.decrypt(ciphertext), AES.block_size)
    if algo == PBE_3DES:
        cipher = DES3.new(key, DES3.MODE_CBC, iv)
        return unpad(cipher.decrypt(ciphertext), DES3.block_size)
    raise ValueError(f"unsupported PBE algorithm: {algo}")


def _getLoginData(directory, log_info=None):
    def _log(msg):
        if log_info:
            log_info(msg)

    logins = []
    sqlite_file = directory / 'signons.sqlite'
    json_file = directory / 'logins.json'
    if json_file.exists():
        _log(f"firefox: reading {json_file}")
        loginf = open(json_file, 'r').read()
        jsonLogins = json.loads(loginf)
        if 'logins' not in jsonLogins:
            _log(f"firefox: no 'logins' key in {json_file}")
            return []
        for row in jsonLogins['logins']:
            encUsername = row['encryptedUsername']
            encPassword = row['encryptedPassword']
            logins.append((_decodeLoginData(encUsername), _decodeLoginData(encPassword), row['hostname']))
        return logins
    elif sqlite_file.exists():
        _log(f"firefox: reading {sqlite_file}")
        conn = sqlite3.connect(sqlite_file)
        c = conn.cursor()
        c.execute("SELECT * FROM moz_logins;")
        for row in c:
            encUsername = row[6]
            encPassword = row[7]
            logins.append((_decodeLoginData(encUsername), _decodeLoginData(encPassword), row[1]))
        return logins
    _log(f"firefox: no logins.json/signons.sqlite in {directory}")
    return []


def _extractSecretKey(masterPassword, keyData, log_info=None):
    def _log(msg):
        if log_info:
            log_info(msg)

    pwdCheck = keyData[b'password-check']
    entrySaltLen = pwdCheck[1]
    entrySalt = pwdCheck[3:3 + entrySaltLen]
    encryptedPasswd = pwdCheck[-16:]
    globalSalt = keyData[b'global-salt']
    cleartextData = _decryptMoz3DES(globalSalt, masterPassword, entrySalt, encryptedPasswd)
    if cleartextData != b'password-check\x02\x02':
        err = ("wrong master password; check -master-password" if masterPassword
               else "master password is set; use -master-password")
        _log(f"firefox: password check failed ({err})")
        return None, err
    if CKA_ID not in keyData:
        _log("firefox: CKA_ID not found in key3.db")
        return None, "CKA_ID not found in key3.db"
    privKeyEntry = keyData[CKA_ID]
    saltLen = privKeyEntry[1]
    nameLen = privKeyEntry[2]
    privKeyEntryASN1 = decoder.decode(privKeyEntry[3 + saltLen + nameLen:])
    entrySalt = privKeyEntryASN1[0][0][1][0].asOctets()
    privKeyData = privKeyEntryASN1[0][1].asOctets()
    privKey = _decryptMoz3DES(globalSalt, masterPassword, entrySalt, privKeyData)
    privKeyASN1 = decoder.decode(privKey)
    prKey = privKeyASN1[0][2].asOctets()
    prKeyASN1 = decoder.decode(prKey)
    return long_to_bytes(prKeyASN1[0][3]), None


def _decryptPBE(decodedItem, masterPassword, globalSalt, log_info=None):
    def _log(msg):
        if log_info:
            log_info(msg)

    pbeAlgo = str(decodedItem[0][0][0])
    if pbeAlgo == '1.2.840.113549.1.12.5.1.3':
        _log("firefox: PBE algorithm: pbeWithSha1AndTripleDES-CBC")
        entrySalt = decodedItem[0][0][1][0].asOctets()
        cipherT = decodedItem[0][1].asOctets()
        key = _decryptMoz3DES(globalSalt, masterPassword, entrySalt, cipherT)
        return key[:24], pbeAlgo
    elif pbeAlgo == '1.2.840.113549.1.5.13':
        _log("firefox: PBE algorithm: pkcs5 pbes2 (PBKDF2)")
        entrySalt = decodedItem[0][0][1][0][1][0].asOctets()
        iterationCount = int(decodedItem[0][0][1][0][1][1])
        keyLength = int(decodedItem[0][0][1][0][1][2])
        k = sha1(globalSalt + masterPassword).digest()
        key = pbkdf2_hmac('sha256', k, entrySalt, iterationCount, dklen=keyLength)
        iv = b'\x04\x0e' + decodedItem[0][0][1][1][1].asOctets()
        cipherT = decodedItem[0][1].asOctets()
        clearText = AES.new(key, AES.MODE_CBC, iv).decrypt(cipherT)
        # Strip PKCS#7 padding: the decrypted key material is keyLength bytes.
        return clearText[:keyLength], pbeAlgo
    else:
        _log(f"firefox: unsupported PBE algorithm: {pbeAlgo}")
        return None, None


def _getKey(masterPassword, directory, log_info=None):
    def _log(msg):
        if log_info:
            log_info(msg)

    if (directory / 'key4.db').exists():
        _log(f"firefox: reading key4.db at {directory / 'key4.db'}")
        conn = sqlite3.connect(directory / 'key4.db')
        c = conn.cursor()
        c.execute("SELECT item1,item2 FROM metadata WHERE id = 'password';")
        row = c.fetchone()
        if not row:
            _log("firefox: no password metadata in key4.db")
            return None, None, "no password metadata in key4.db"
        globalSalt = row[0]
        item2 = row[1]
        decodedItem2 = decoder.decode(item2)
        clearText, algo = _decryptPBE(decodedItem2, masterPassword, globalSalt, log_info)
        if clearText is None:
            return None, None, "unsupported PBE algorithm"
        if clearText != b'password-check\x02\x02':
            err = ("wrong master password; check -master-password" if masterPassword
                   else "master password is set; use -master-password")
            _log(f"firefox: password check failed ({err})")
            return None, None, err

        _log("firefox: password check OK")
        c.execute("SELECT a11,a102 FROM nssPrivate;")
        row = None
        for candidate in c:
            if candidate[0] is not None and candidate[1] == CKA_ID:
                row = candidate
                break
        if row is None:
            _log("firefox: no usable entry with CKA_ID in nssPrivate")
            return None, None, "no usable entry with CKA_ID in nssPrivate"

        decoded_a11 = decoder.decode(row[0])
        clearText, algo = _decryptPBE(decoded_a11, masterPassword, globalSalt, log_info)
        if clearText is None:
            return None, None, "unsupported PBE algorithm"
        # AES-256 needs the full 32-byte key; 3DES uses 24 bytes.
        return clearText, algo, None
    elif (directory / 'key3.db').exists():
        _log(f"firefox: reading key3.db at {directory / 'key3.db'}")
        keyData = _readBsddb(directory / 'key3.db')
        key, err = _extractSecretKey(masterPassword, keyData, log_info)
        if key is None:
            return None, None, err or "failed to derive key from key3.db"
        return key, '1.2.840.113549.1.12.5.1.3', None
    _log(f"firefox: no key4.db/key3.db in {directory}")
    return None, None, "no key4.db/key3.db"


def decrypt_firefox_profile(profile_dir, master_password=b'', log_info=None):
    def _log(msg):
        if log_info:
            log_info(msg)

    profile_path = Path(profile_dir)
    _log(f"firefox: opening profile {profile_path}")

    try:
        key, algo, err = _getKey(master_password, profile_path, log_info)
    except Exception as e:
        return None, f"key database error: {e}"
    if key is None:
        return None, err or "Failed to derive key"

    _log(f"firefox: key derived (algo={algo}, key_len={len(key)})")

    logins = _getLoginData(profile_path, log_info)
    if not logins:
        return [], None

    _log(f"firefox: found {len(logins)} logins")

    results = []
    for i in logins:
        try:
            iv_u = i[0][1]
            ct_u = i[0][2]
            user = _decrypt_cbc(key, algo, iv_u, ct_u).decode('utf-8', errors='ignore')
            iv_p = i[1][1]
            ct_p = i[1][2]
            pwd = _decrypt_cbc(key, algo, iv_p, ct_p).decode('utf-8', errors='ignore')
            results.append((i[2], user, pwd))
        except Exception as e:
            _log(f"firefox: failed to decrypt entry: {e}")
            continue

    return results, None
