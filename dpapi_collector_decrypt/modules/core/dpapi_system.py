"""Extract DPAPI_SYSTEM (machine/user) keys from the SECURITY hive.

Current impacket exposes ``LSASecrets(..., perSecretCallback=...)``. That is
the supported way to capture DPAPI_SYSTEM without printing the other LSA
secrets. The old code replaced the private ``__printSecret`` method with a
two-argument function, but impacket calls it with three arguments
(name, secretItem, isHistory), so the replacement raised TypeError and the
keys were never captured. This module uses the public callback instead.
"""
import inspect
import os

try:
    from impacket.dpapi import DPAPI_SYSTEM
    from impacket.examples.secretsdump import LocalOperations, LSASecrets
    _IMPACKET_OK = True
except ImportError:
    _IMPACKET_OK = False

try:
    import Registry  # noqa: F401
    _REGISTRY_OK = True
except ImportError:
    _REGISTRY_OK = False


def _hex_to_bytes(value):
    value = value.strip()
    if value.lower().startswith('0x'):
        value = value[2:]
    return bytes.fromhex(value)


def _parse_callback_secret(secret):
    """Parse 'dpapi_machinekey:0x...\\ndpapi_userkey:0x...' (impacket >= 0.12)."""
    if not isinstance(secret, str):
        return None
    lines = [line.strip() for line in secret.splitlines() if line.strip()]
    if len(lines) < 2:
        return None
    if not lines[0].lower().startswith('dpapi_machinekey:'):
        return None
    if not lines[1].lower().startswith('dpapi_userkey:'):
        return None
    try:
        machine = _hex_to_bytes(lines[0].split(':', 1)[1])
        user = _hex_to_bytes(lines[1].split(':', 1)[1])
    except (ValueError, IndexError):
        return None
    if len(machine) < 20 or len(user) < 20:
        return None
    return machine[:20], user[:20]


def _parse_raw_secret(secret_item):
    """Parse the raw DPAPI_SYSTEM LSA secret (bytes, legacy variants)."""
    try:
        blob = DPAPI_SYSTEM(secret_item)
        return bytes(blob['MachineKey']), bytes(blob['UserKey'])
    except Exception:
        return None


def get_dpapi_system_keys(system_hive, security_hive, log_debug=None):
    """Return (machine_key, user_key) from the SECURITY hive.

    Raises RuntimeError/FileNotFoundError with a short reason on failure.
    """
    def _dbg(msg):
        if log_debug:
            log_debug(msg)

    if not _IMPACKET_OK:
        raise RuntimeError("impacket is not installed")
    if not _REGISTRY_OK:
        raise RuntimeError("python-registry is not installed (pip install python-registry)")
    if not os.path.isfile(system_hive):
        raise FileNotFoundError(f"SYSTEM hive not found: {system_hive}")
    if not os.path.isfile(security_hive):
        raise FileNotFoundError(f"SECURITY hive not found: {security_hive}")

    try:
        boot_key = LocalOperations(system_hive).getBootKey()
    except Exception as e:
        raise RuntimeError(f"failed to get boot key from SYSTEM hive: {e}")

    captured = {}

    def _record(machine, user):
        captured['machine'] = bytes(machine)
        captured['user'] = bytes(user)

    def _per_secret(secret_type, secret):
        if 'user' in captured:
            return
        parsed = _parse_callback_secret(secret)
        if not parsed and isinstance(secret, (bytes, bytearray)):
            parsed = _parse_raw_secret(secret)
        if (not parsed and isinstance(secret, str)
                and secret.upper().startswith('DPAPI_SYSTEM:')):
            # LSA_RAW fallback: "DPAPI_SYSTEM:<hex>"
            try:
                parsed = _parse_raw_secret(bytes.fromhex(secret.split(':', 1)[1].strip()))
            except ValueError:
                parsed = None
        if parsed:
            _record(*parsed)

    try:
        params = inspect.signature(LSASecrets.__init__).parameters
    except (TypeError, ValueError):
        params = {}

    if 'perSecretCallback' not in params:
        raise RuntimeError(
            "impacket is too old: LSASecrets.perSecretCallback is missing. "
            "Install impacket>=0.12 (pip install -U impacket)."
        )

    lsa = LSASecrets(
        security_hive, boot_key, None,
        isRemote=False, history=False, perSecretCallback=_per_secret,
    )

    dump_error = None
    try:
        lsa.dumpSecrets()
    except Exception as e:
        # Some impacket builds fail on unrelated LSA secrets after
        # DPAPI_SYSTEM has already been delivered to the callback.
        dump_error = e
        _dbg(f"dpapi_system: dumpSecrets() error: {e}")

    if 'machine' not in captured or 'user' not in captured:
        if dump_error:
            raise RuntimeError(f"failed to read DPAPI_SYSTEM: {dump_error}")
        raise RuntimeError("DPAPI_SYSTEM secret not found in SECURITY hive")

    return captured['machine'], captured['user']
