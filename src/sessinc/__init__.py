import argparse
from importlib.metadata import PackageNotFoundError, version

import exploit_utils as exp

try:
    __version__ = version("sessinc")
except PackageNotFoundError:
    __version__ = "unkown"

banner = rf"""
               _
  ______ _____(_)_ _  __  v{__version__}
 (_-< -_|_-<_-< | ' \/ _|
 /__|___/__/__/_|_||_\__|
"""

http = exp.http.get_session()
log = exp.log.get_logger()


def get_args() -> argparse.Namespace:
    """获取命令行参数"""
    # TODO: 添加配置组
    parser = exp.args.Parser()
    parser.add_argument(
        "--version",
        "-v",
        help="show program's version number and exit",
        action="version",
        version=f"SessInc v{__version__}",
    )
    parser.load_args(
        [
            exp.args.URL({"help": "存在文件包含的地址"}),
            exp.args.FILE({"help": "从文件导入 url"}),
            exp.args.COMMAND({"help": "写入 session 文件的 php 命令", "default": ""}),
        ]
    )
    parser.add_argument(
        "--vuln-arg",
        "-va",
        help="文件包含中指定文件地址的参数, 格式为 `传参方式@参数名`, 如: POST@a GET@b",
    )
    parser.add_argument(
        "--save-path",
        "-s",
        help="session 存储位置, 默认为 `/tmp`; 当需要进行目录穿越时, 在这里指定穿越格式, 如 `../../tmp`",
        default="/tmp",
    )
    parser.add_argument(
        "--load-cmd", "-lc", help="从文件导入要写入 seesion 文件的 php 命令"
    )
    parser.add_argument(
        "--flag",
        help="当文件包含线程检测到该内容时视作包含成功",
        default="SessionIncludeOK",
    )
    parser.add_argument(
        "--max-try",
        "-m",
        help="文件包含最大尝试次数, 默认为无限次",
        type=int,
        default=-1,
    )
    parser.add_argument(
        "--method", "-M", help="文件包含时使用的请求方法, 默认为 GET", default="GET"
    )
    parser.add_argument(
        "--params",
        "-P",
        help='自定义查询参数, 只会在进行文件包含时生效; 请使用 JSON 格式输入, 如: {"value": 123}',
        default="{}",
    )
    parser.add_argument(
        "--body",
        "-B",
        help='自定义请求体, 只会在进行文件包含时生效; 请使用 JSON 格式输入, 如: {"value": 123}',
        default="{}",
    )
    parser.add_argument(
        "--cookies",
        "-C",
        help='自定义 Cookies; 请使用 JSON 格式输入, 如: {"MyToken": "Admin123"}',
        default="{}",
    )
    parser.add_argument(
        "--headers",
        "-H",
        help='自定义请求头; 请使用 JSON 格式输入, 如 {"X-Forwarded-For": "127.0.0.1"}',
        default="{}",
    )
    # TODO 支持导入 http 报文模板
    # parser.add_argument("--template", "-t", help="导入 HTTP 报文模板")
    parser.add_argument(
        "--upload-thread", "-ut", help="文件上传线程数, 默认为 1", type=int, default=1
    )
    parser.add_argument(
        "--include-thread",
        "-it",
        help="文件包含线程数, 默认为 10",
        type=int,
        default=10,
    )
    parser.add_argument(
        "--up-lowest",
        "-ul",
        help="当文件上传的速度小于该值时, 放弃任务 (单位 次/s), 默认值为 0",
        type=int,
        default=0,
    )
    parser.add_argument(
        "--in-lowest",
        "-il",
        help="当文件包含的速度小于该值时, 放弃任务 (单位 次/s), 默认值为 0",
        type=int,
        default=0,
    )
    parser.add_argument(
        "--size",
        help="文件上传时上传的文件大小, 单位为 kb, 默认值为 10",
        type=int,
        default=10,
    )
    parser.add_argument("--no-presend", help="不进行预访问", action="store_true")
    parser.add_argument("--no-report", help="不记录运行结果", action="store_true")
    return parser.parse_args()


def main() -> None:
    # args = get_args()
    exp.misc.show_banner(banner)

    exp.http.no_warn()
