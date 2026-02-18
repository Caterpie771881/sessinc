from typing import Literal

from pydantic import BaseModel


class SessincConfig(BaseModel):
    """配置文件数据模型"""

    class Vuln(BaseModel):
        arg: str
        field: Literal["params", "headers", "cookies", "data"] = "params"

    class Request(BaseModel):
        method: str = "GET"
        params: dict[str, str] = {}
        headers: dict[str, str] = {}
        cookies: dict[str, str] = {}
        data: dict[str, str] = {}

    class Upload(BaseModel):
        threads: int = 1
        size: int = 10
        lowest_speed: int = 0

    class Include(BaseModel):
        threads: int = 10
        max_try: int = -1
        lowest_speed: int = 0

    class Session(BaseModel):
        save_path: str = "/tmp"
        crossing_depth: int = 0
        command: str = ""

    vuln: Vuln
    request: Request = Request()
    upload: Upload = Upload()
    include: Include = Include()
    session: Session = Session()


def load_config(options: dict) -> SessincConfig:
    global config
    SessincConfig.model_validate(options)
    return SessincConfig(**options)
