class AlertNode:
    def __init__(self, timestamp, source_ip, alert_type, severity):
        self.timestamp = timestamp
        self.source_ip = source_ip
        self.alert_type = alert_type
        self.severity = severity
        self.next = None
        self.prev = None

class AlertLinkedList:
    def __init__(self):
        self.head = None
        self.tail = None

    def add_alert(self, timestamp, source_ip, alert_type, severity):
        new_node = AlertNode(timestamp, source_ip, alert_type, severity)
        if not self.head:
            self.head = self.tail = new_node
        else:
            new_node.prev = self.tail
            self.tail.next = new_node
            self.tail = new_node