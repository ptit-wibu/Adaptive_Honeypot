import datetime

from network.events import NetworkEvent
from detection.rules import (
    AttackerHistory,
    PortScanRule,
    RuleSeverity,
)


def create_event(timestamp, destination_port):
    return NetworkEvent(
        timestamp=timestamp,
        source_ip="192.168.1.100",
        source_port=50000,
        destination_port=destination_port,
        protocol="TCP",
        payload=b"",
        connection_id="test-connection",
    )


def add_port_events(history, base_time, ports):
    for offset, port in enumerate(ports):
        history.port_events.append(
            (
                base_time + datetime.timedelta(seconds=offset),
                port,
            )
        )


def test_port_scan_detects_sequential_ports():
    """
    5 port liên tiếp phải phát hiện PORT_SCAN.
    """
    rule = PortScanRule()

    history = AttackerHistory()

    base_time = datetime.datetime.now()

    add_port_events(
        history,
        base_time,
        [21, 22, 23, 24, 25],
    )

    event = create_event(
        base_time + datetime.timedelta(seconds=5),
        25,
    )

    evidence = rule.evaluate(event, history)

    assert evidence is not None
    assert evidence.rule_name == "PORT_SCAN"
    assert evidence.severity == RuleSeverity.HIGH


def test_port_scan_detects_sequential_ports_with_duplicate():
    """
    Duplicate port không được reset sequence.

    [21, 22, 22, 23, 24, 25]
    vẫn phải phát hiện vì có chuỗi:
    21 -> 22 -> 23 -> 24 -> 25
    """
    rule = PortScanRule()

    history = AttackerHistory()

    base_time = datetime.datetime.now()

    add_port_events(
        history,
        base_time,
        [21, 22, 22, 23, 24, 25],
    )

    event = create_event(
        base_time + datetime.timedelta(seconds=6),
        25,
    )

    evidence = rule.evaluate(event, history)

    assert evidence is not None
    assert evidence.rule_name == "PORT_SCAN"


def test_port_scan_does_not_detect_short_sequence():
    """
    Không có 5 port liên tiếp và số port unique < 15
    thì không được phát hiện.
    """
    rule = PortScanRule()

    history = AttackerHistory()

    base_time = datetime.datetime.now()

    add_port_events(
        history,
        base_time,
        [21, 22, 23, 25, 26, 27],
    )

    event = create_event(
        base_time + datetime.timedelta(seconds=6),
        27,
    )

    evidence = rule.evaluate(event, history)

    assert evidence is None


def test_port_scan_detects_15_unique_ports():
    """
    15 port khác nhau trong time window phải phát hiện
    dù các port không liên tiếp.
    """
    rule = PortScanRule()

    history = AttackerHistory()

    base_time = datetime.datetime.now()

    ports = [
        21, 80, 443, 8080, 3306,
        5432, 6379, 27017, 1433, 1521,
        3389, 5900, 9200, 11211, 5000,
    ]

    add_port_events(
        history,
        base_time,
        ports,
    )

    event = create_event(
        base_time + datetime.timedelta(seconds=15),
        5000,
    )

    evidence = rule.evaluate(event, history)

    assert evidence is not None
    assert evidence.rule_name == "PORT_SCAN"
    assert evidence.severity == RuleSeverity.HIGH


def test_port_scan_ignores_events_outside_time_window():
    """
    Các event cũ hơn 120 giây không được tính vào detection.
    """
    rule = PortScanRule()

    history = AttackerHistory()

    base_time = datetime.datetime.now()

    add_port_events(
        history,
        base_time - datetime.timedelta(seconds=130),
        [21, 22, 23, 24, 25],
    )

    event = create_event(
        base_time,
        25,
    )

    evidence = rule.evaluate(event, history)

    assert evidence is None

