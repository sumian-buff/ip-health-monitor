"""Independent offline upgrade or recovery. No unattended switch or automatic app launch."""
from pathlib import Path
import os
import sqlite3
import sys

import win32api
import win32con as w

from manager.transfer import Switch, V3, V4, single_writer

TITLE = "IP 健康监测  ·  升级与回退"
WARNINGS = {
    "BUSY":"监测器还在运行。请右键桌面灯或托盘图标，退出监测器，再重新打开本工具。如果已退出，请等待几秒。",
    "MANIFEST":"安装清单和这两个版本不匹配。请核对来源及版本，并完整解压原包。",
    "PROGRAM":"程序文件缺少、改动或多出未知内容。请先用对应版本的安装管理核验文件。",
    "CHANGED":"升级后重新绑定过线路，或文件在操作期间发生改变。需要保留新版，不能直接合并。",
    "CHOICES":"升级后改过设置。请先恢复升级时的偏好并关闭新增选项，再试一次。请勿直接用备份覆盖当前文件。",
    "PATH":"请先在 4.0 设置中移除本程序添加的 PATH 条目、关闭终端功能，再退出监测器。",
    "EMPTY":"没有找到可迁移的旧版记录。首次安装请在 Windows 版中打开「安装管理」。",
    "HISTORY":"存在仅 4.0 能识别的绑定或站点记录。为避免丢失，请继续使用 4.0。",
    "REPUTATION":"存在 4.0 专用的信誉查询预算或暂停。请保留新版，避免绕过等待时间。",
    "RECOVERY":"检查点有变化，无法自动覆盖。请保留现有资料和备份，核实哪个版本有最新记录。",
    "RECOVERY_LOCATION":"请把本工具放回上次执行时的目录，保留原有入口，再打开一次。",
    "LOCK":"数据库仍被占用或上次没有正常退出。请先正常打开并退出对应版本，再试一次。",
    "BACKUP":"没有匹配本次升级的完整备份。全新安装无需回退，请使用安装管理。",
    "NOT_ENOUGH_SPACE":"空间不足。请先释放磁盘空间，不要清除监测器的资料和回退副本。",
    "FOREIGN_LINK":"开始菜单或登录入口指向其他程序，已保留原样。请核对快捷方式归属。",
    "LINK":"发现重定向路径或额外硬链接。请保留现有文件，检查目录。",
    "CONFIG_BINDING":"设置与已确认的绑定不匹配，请先用原版本检查本机配置。",
    "IDENTITY":"本机身份无法验证。请用完成绑定的 Windows 帐号重试。",
    "DATABASE_VERSION":"记录格式与版本不对应。请用原版本检查记录，保留所有资料。",
}


def message(line, *, confirm=False, error=False):
    flags = w.MB_ICONWARNING if error or confirm else w.MB_ICONINFORMATION
    flags |= w.MB_YESNO | w.MB_DEFBUTTON2 if confirm else w.MB_OK
    return win32api.MessageBox(0, line, TITLE, flags) == w.IDYES


def run(tool):
    with single_writer(tool.root):
        if os.path.lexists(tool.journal):
            if not message("上次版本切换被中断。是否核对文件，并恢复切换前的配套版本和入口？\n\n"
                           "文件已被其他程序改动时会停止。请保持监测器关闭。", confirm=True):
                return
            result = tool.recover()
        else:
            current = tool.current()
            target = V4 if current == V3 else V3
            if target == V4:
                body = "将保留旧程序，备份并迁移原设置、历史、暂停、登录入口和守护模式。\n" \
                       "新增信誉查询、终端和代开代理默认关闭，不会修改 PATH。"
            else:
                body = "会先完整保存 4.0 记录，再迁回旧版支持的历史、预算、等待时间及暂停。\n" \
                       "4.0 的判断快照仅保存在本机备份中。新绑定、专用额度或设置冲突时会停止。"
            if not message(f"从 {current} 切换到 {target} 吗？\n\n{body}\n\n"
                           "只处理当前 Windows 用户。整个过程离线，请先保持监测器关闭。"
                           "\n选择「否」可取消。", confirm=True):
                return
            result = tool.switch(target)
    message("已核验并切换至 " + result + "。\n\n"
            "请从开始菜单打开「IP 健康监测」，等待本轮检查完成。\n"
            "原资料已在本机保存。不要手动打开旧版目录中的程序。")


def main():
    media = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
    tool = Switch(media)
    if sys.argv[1:] == ["--verify-media"]:
        try:
            tool.media_check()
            from manager.transfer import ld
            for p in ("legacy/legacy301.sql","config.json","legacy.schema.json",
                      "config.schema.json","regions.json","schema.sql","retention.sql"):
                ld.filebytes(ld.ASSET / p)
        except Exception:
            return 2
        return 0
    if sys.argv[1:]:
        return 2
    try:
        run(tool)
    except Exception as err:
        text = WARNINGS.get(str(err))
        if text is None:
            if isinstance(err, sqlite3.OperationalError):
                text = WARNINGS["LOCK"]
            elif isinstance(err, FileNotFoundError):
                text = "程序、媒体或备份文件缺失。请完整解压，核对安装版本与原备份。"
            else:
                text = "文件、权限、可用空间或本机加密校验异常。请保留资料，检查原版本和备份。"
        if os.path.lexists(tool.journal) and str(err) != "BUSY":
            text += "\n\n存在未完成的切换。请先不要启动监测器。在本目录重新打开本工具核对和恢复。"
        message("未完成切换\n\n" + text, error=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
