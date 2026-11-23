import os
import glob
import xml.etree.ElementTree as ET
from .base import BaseModule
from .core.dpapi_system import get_dpapi_system_keys

try:
    from impacket.dpapi import MasterKeyFile, MasterKey, DPAPI_BLOB
    _IMPACKET_OK = True
except ImportError:
    _IMPACKET_OK = False


class Module(BaseModule):
    name = "wifi"
    description = "Wi-Fi profiles (Wlansvc) — SSID + decrypted PSK"

    def _get_dpapi_system_keys(self, system_hive, security_hive):
        # Shared helper: uses LSASecrets(perSecretCallback=...) instead of
        # monkeypatching the private __printSecret method.
        return get_dpapi_system_keys(system_hive, security_hive, self.log_debug)

    def _load_master_key(self, path, key):
        with open(path, 'rb') as f:
            data = f.read()
        mkf = MasterKeyFile(data)
        hdr = len(mkf)
        mkl = mkf['MasterKeyLen']
        if mkl == 0:
            return None
        mk = MasterKey(data[hdr:hdr + mkl])
        mk.decrypt(key)
        return mk.decryptedKey

    def _find_master_key_file(self, protect_dir, guid_lower):
        for root, _dirs, files in os.walk(protect_dir):
            for fn in files:
                if fn.lower() == guid_lower:
                    return os.path.join(root, fn)
        return None

    def _decrypt_key_material(self, key_material_hex, ip, log_debug=None):
        def _dbg(msg):
            if log_debug:
                log_debug(msg)

        if not _IMPACKET_OK:
            return None, "impacket is not installed"
        if not key_material_hex:
            return None, "empty keyMaterial"

        try:
            blob_bytes = bytes.fromhex(key_material_hex.strip())
        except Exception as e:
            return None, f"hex decode failed: {e}"

        try:
            blob = DPAPI_BLOB(blob_bytes)
        except Exception as e:
            return None, f"DPAPI_BLOB parse failed: {e}"

        import uuid
        try:
            guid = str(uuid.UUID(bytes_le=bytes(blob["GuidMasterKey"]))).lower()
        except Exception as e:
            return None, f"failed to read GuidMasterKey: {e}"

        _dbg(f"wifi: keyMaterial GuidMasterKey={guid}")

        ip_root = os.path.join(self.loot_dir, ip)
        system_protect = os.path.join(ip_root, 'Windows', 'System32', 'Microsoft', 'Protect', 'S-1-5-18')
        mkm_path = self._find_master_key_file(system_protect, guid)
        if not mkm_path:
            return None, f"SYSTEM master key {guid} not found under {system_protect}"

        system_hive = os.path.join(ip_root, 'Windows', 'System32', 'config', 'SYSTEM')
        security_hive = os.path.join(ip_root, 'Windows', 'System32', 'config', 'SECURITY')

        try:
            machine_key, user_key = self._get_dpapi_system_keys(system_hive, security_hive)
        except Exception as e:
            return None, f"failed to get DPAPI_SYSTEM: {e}"

        system_mk = self._load_master_key(mkm_path, user_key)
        if not system_mk:
            system_mk = self._load_master_key(mkm_path, machine_key)
        if not system_mk:
            return None, "failed to decrypt SYSTEM master key"

        try:
            cleartext = blob.decrypt(system_mk, entropy=None)
        except Exception as e:
            return None, f"blob decrypt failed: {e}"

        if not cleartext:
            return None, "blob decrypt returned empty"

        nul = cleartext.find(b'\x00')
        if nul != -1:
            cleartext = cleartext[:nul]
        try:
            password = cleartext.decode('utf-8')
        except Exception:
            password = cleartext.decode('utf-8', errors='replace')

        return password, None

    def process(self, ip, user, user_dir):
        ip_root = os.path.join(self.loot_dir, ip)
        interfaces = os.path.join(
            ip_root, 'ProgramData', 'Microsoft', 'Wlansvc', 'Profiles', 'Interfaces'
        )
        if not os.path.isdir(interfaces):
            self.log_info(f"{self.name}: no Interfaces dir at {interfaces}")
            return None

        system_hive = os.path.join(ip_root, 'Windows', 'System32', 'config', 'SYSTEM')
        security_hive = os.path.join(ip_root, 'Windows', 'System32', 'config', 'SECURITY')
        system_protect = os.path.join(ip_root, 'Windows', 'System32', 'Microsoft', 'Protect', 'S-1-5-18')

        missing = []
        if not os.path.isfile(system_hive):
            missing.append(system_hive)
        if not os.path.isfile(security_hive):
            missing.append(security_hive)
        if not os.path.isdir(system_protect):
            missing.append(system_protect + '/')

        if missing:
            self.log_fail(f"{self.name}: requires SYSTEM/SECURITY hives and SYSTEM Protect to decrypt keyMaterial.")
            for m in missing:
                self.log_fail(f"  {m}")
            self.log_fail(f"{self.name}: collect them and re-run the module.")
            return None

        xmls = glob.glob(os.path.join(interfaces, '**', '*.xml'), recursive=True)
        if not xmls:
            self.log_info(f"{self.name}: no Wi-Fi XML profiles in {interfaces}")
            return None

        results = []
        for path in xmls:
            try:
                tree = ET.parse(path)
                root = tree.getroot()
            except Exception as e:
                self.log_info(f"{self.name}: failed to parse {path}: {e}")
                continue

            ns = {'ns': root.tag.split('}')[0].strip('{')} if '}' in root.tag else {}
            def _find(tag):
                if ns:
                    return root.find(f".//ns:{tag}", ns)
                return root.find(f".//{tag}")

            ssid_el = _find('name')
            if ssid_el is None:
                continue
            ssid = ssid_el.text or ""

            key_el = _find('keyMaterial')
            key_material_hex = key_el.text.strip() if key_el is not None and key_el.text else None

            auth = _find('authentication')
            enc = _find('encryption')
            auth_text = auth.text if auth is not None else ""
            enc_text = enc.text if enc is not None else ""

            target = f"Wi-Fi: {ssid} ({auth_text}/{enc_text})"

            if not key_material_hex:
                results.append((target, ssid, ""))
                continue

            password, err = self._decrypt_key_material(key_material_hex, ip, self.log_debug)
            if err:
                self.log_info(f"{self.name}: failed to decrypt keyMaterial for {ssid}: {err}")
                results.append((target, ssid, ""))
            else:
                results.append((target, ssid, password))

        if results:
            self.log_info(f"{self.name}: found {len(results)} Wi-Fi profile(s)")
        else:
            self.log_info(f"{self.name}: no Wi-Fi profiles parsed")
        return results if results else None
