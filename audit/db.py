from shared.contracts import Event

_TRAIL: list[Event] = []


def log_action(event: Event) -> None:
    _TRAIL.append(event)


def get_trail(session_id: str) -> list[Event]:
    return [event for event in _TRAIL if event.session_id == session_id]
