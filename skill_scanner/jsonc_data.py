"""JSON with comments and trailing commas; strings are never rewritten as syntax."""
import json

from .inventory import json_pairs


def parse_jsonc(body):
    characters, index, quoted, escaped = list(body), 0, False, False
    while index < len(characters):
        char = characters[index]
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
            index += 1
        elif char == '"':
            quoted = True
            index += 1
        elif body[index:index + 2] == "//":
            end = body.find("\n", index + 2)
            end = len(body) if end < 0 else end
            characters[index:end] = " " * (end - index)
            index = end
        elif body[index:index + 2] == "/*":
            end = body.find("*/", index + 2)
            if end < 0:
                raise ValueError("Unclosed JSONC comment")
            for location in range(index, end + 2):
                if characters[location] not in "\r\n":
                    characters[location] = " "
            index = end + 2
        else:
            index += 1
    if quoted:
        raise ValueError("Unclosed JSONC string")
    quoted = escaped = False
    for index, char in enumerate(characters):
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char == ",":
            end = index + 1
            while end < len(characters) and characters[end].isspace():
                end += 1
            if end < len(characters) and characters[end] in "]}":
                characters[index] = " "
    value = json.loads("".join(characters), object_pairs_hook=json_pairs,
                       parse_constant=lambda value: (_ for _ in ()).throw(ValueError("Nonfinite JSONC value")))
    if not isinstance(value, dict):
        raise ValueError("Configuration must be a mapping")
    return value
