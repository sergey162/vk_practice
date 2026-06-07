class PortWatcherError(Exception):
    pass

class ConfigurationError(PortWatcherError):
    pass

class ScannerError(PortWatcherError):
    pass

class DatabaseError(PortWatcherError):
    pass

class NotificationError(PortWatcherError):
    pass