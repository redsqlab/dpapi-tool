import os
import glob
import re
from .base import BaseModule


class Module(BaseModule):
    name = "powershell_history"
    description = "PowerShell history (ConsoleHost_history.txt)"

    PATTERNS = [
        (re.compile(r'net(?:\.exe)?\s+use\s+\S+\s+.*?/user:(\S+)\s+(\S+)', re.IGNORECASE),
         "net use"),
        (re.compile(r'runas\s+/user:(\S+)', re.IGNORECASE),
         "runas"),
        (re.compile(r'ConvertTo-SecureString\s+["\']([^"\']+)["\'].*?-AsPlainText', re.IGNORECASE),
         "ConvertTo-SecureString"),
        (re.compile(r'PSCredential\s*\(\s*["\']([^"\']+)["\'].*?["\']([^"\']+)["\']', re.IGNORECASE),
         "PSCredential"),
        (re.compile(r'sqlcmd\s+.*?-U\s+(\S+)\s+.*?-P\s+(\S+)', re.IGNORECASE),
         "sqlcmd"),
        (re.compile(r'(?:password|passwd|pwd)\s*[=:]\s*["\']?([^\s"\']+)', re.IGNORECASE),
         "password="),
        (re.compile(r'-Password\s+["\']?([^\s"\']+)', re.IGNORECASE),
         "-Password"),
    ]

    def process(self, ip, user, user_dir):
        root = self.user_root(ip, user)
        ps_dir = os.path.join(
            root, 'AppData', 'Roaming', 'Microsoft', 'Windows', 'PowerShell'
        )

        candidates = glob.glob(os.path.join(ps_dir, '*', 'ConsoleHost_history.txt'))
        if not candidates:
            self.log_info(f"{self.name}: no ConsoleHost_history.txt in {ps_dir}/")
            return None

        hist = candidates[0]
        if os.path.getsize(hist) == 0:
            self.log_info(f"{self.name}: {os.path.basename(os.path.dirname(hist))}/ConsoleHost_history.txt is empty")
            return None

        results = []
        try:
            with open(hist, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    results.append((line, "", ""))
        except Exception as e:
            self.log_info(f"{self.name}: failed to read {hist}: {e}")
            return None

        if results:
            self.log_info(f"{self.name}: {len(results)} history line(s)")
        return results if results else None




