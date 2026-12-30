"""Input bounds and localized errors shared by forms, storage and process control."""

import re


class Problem(RuntimeError):
    """A message that can be shown in the local UI."""

    def __init__(self, source, **values):
        self.source = source
        self.values = values
        super().__init__(self.localized(str))

    def localized(self, tr):
        text = tr(self.source)
        return text.format(**self.values) if self.values else text


NAME = re.compile(r"[a-zA-Z0-9_-]{1,40}")


def number(text, low, high):
    if not re.fullmatch(r"[0-9]{1,20}", text) or not low <= int(text) <= high:
        raise Problem("数值超出允许范围")
    return int(text)
