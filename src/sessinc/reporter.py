from pathlib import Path

from exploit_utils.log import RecordSet


class SessincRecordSet(RecordSet):
    def __init__(self, path: Path | str, close: bool = False, **options) -> None:
        super().__init__(path, **options)
        self._close = close

    def add(self, elm: str) -> None:
        if not self._close:
            super().add(elm)

    def close(self) -> None:
        self._close = True


slow = SessincRecordSet("slow.list")
timeout = SessincRecordSet("timeout.list")
success = SessincRecordSet("success.list")
error = SessincRecordSet("error.list")


def set_save_path(path: Path) -> None:
    for i in (slow, timeout, success, error):
        i.save_path = path / i.save_path


def close_all() -> None:
    for i in (slow, timeout, success, error):
        i.close()
