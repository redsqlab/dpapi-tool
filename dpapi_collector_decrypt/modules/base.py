import os


class BaseModule:
    name = "base"
    description = "Base module"

    def __init__(self, context, creds, backup_keys, loot_dir, debug=False, master_password=''):
        self.context = context
        self.creds = creds
        self.backup_keys = backup_keys
        self.loot_dir = loot_dir
        self.debug = debug
        self.master_password = master_password

    def process(self, ip, user, user_dir):
        raise NotImplementedError

    def log_info(self, msg):
        self.context['info'](msg)

    def log_success(self, msg):
        self.context['success'](msg)

    def log_warn(self, msg):
        self.context['warn'](msg)

    def log_fail(self, msg):
        self.context['fail'](msg)

    def log_debug(self, msg):
        if self.debug:
            self.context['info'](msg)

    def user_root(self, ip, user):
        return os.path.join(self.loot_dir, ip, 'Users', user)
