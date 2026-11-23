import os
import glob
from .base import BaseModule
from .core.firefox_core import decrypt_firefox_profile


class Module(BaseModule):
    name = "firefox"
    description = "Firefox (firefox_core)"

    def process(self, ip, user, user_dir):
        root = self.user_root(ip, user)
        profiles_dir = os.path.join(root, 'AppData', 'Roaming', 'Mozilla', 'Firefox', 'Profiles')
        if not os.path.isdir(profiles_dir):
            self.log_info(f"firefox: no Profiles dir at {profiles_dir}")
            return None

        self.log_info(f"firefox: scanning {profiles_dir}")

        profiles = [p for p in glob.glob(os.path.join(profiles_dir, '*')) if os.path.isdir(p)]
        if not profiles:
            self.log_info(f"firefox: no profiles in {profiles_dir}")
            return None

        results = []
        for profile in profiles:
            pname = os.path.basename(profile)
            self.log_info(f"firefox: profile {pname}")

            logins_json = os.path.join(profile, 'logins.json')
            signons_db = os.path.join(profile, 'signons.sqlite')
            key4_db = os.path.join(profile, 'key4.db')
            key3_db = os.path.join(profile, 'key3.db')

            has_logins = os.path.isfile(logins_json) or os.path.isfile(signons_db)
            has_key = os.path.isfile(key4_db) or os.path.isfile(key3_db)
            if not has_logins and not has_key:
                self.log_info(f"firefox: {pname}: no login data")
                continue

            res, err = decrypt_firefox_profile(
                profile, self.master_password.encode(), self.log_info
            )

            if err:
                self.log_fail(f"firefox: {pname}: {err}")
                continue

            if res:
                self.log_info(f"firefox: {pname}: decrypted {len(res)} entries")
                results.extend(res)

        return results
