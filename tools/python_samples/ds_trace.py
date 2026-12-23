"""Records what custom code is called with, in the file named by DS_TRACE."""
import json
import os


def show(value):
    if hasattr(value, 'target_index'):
        return [value.lines, value.start_line, value.target_index, value.previous_line, value.target_line]
    if hasattr(value, 'secret_type'):
        return [type(value).__module__, type(value).__name__, value.secret_type, value.json()]
    return value


def record(*words, **known) -> None:
    text = json.dumps([*words, {name: show(value) for name, value in sorted(known.items())}]) + '\n'
    file = os.open(os.environ['DS_TRACE'], os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    os.write(file, text.encode())
    os.close(file)
