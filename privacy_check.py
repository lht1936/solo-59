#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
macOS 隐私体检工具
扫描 TCC.db 中的权限授予情况，并结合 Spotlight 元数据判断"长期未使用却仍有权限"的 App。

仅作只读分析，不会修改任何系统数据库。
"""

import argparse
import json
import os
import sqlite3
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

# ---------------- 配置 ----------------

# 重点关注的 TCC 服务（与"隐私与安全性"面板保持一致）
SERVICES = {
    "kTCCServiceMicrophone": {"label": "麦克风", "icon": "🎤"},
    "kTCCServiceCamera":     {"label": "摄像头", "icon": "📷"},
    "kTCCServiceLocation":   {"label": "定位",   "icon": "📍"},
    "kTCCServiceAddressBook": {"label": "通讯录", "icon": "📇"},
    "kTCCServicePhotos":     {"label": "照片",   "icon": "🖼️"},
    "kTCCServiceReminders":  {"label": "提醒事项", "icon": "⏰"},
    "kTCCServiceCalendar":   {"label": "日历",   "icon": "📅"},
    "kTCCServiceScreenCapture": {"label": "屏幕录制", "icon": "🖥️"},
    "kTCCServiceAccessibility": {"label": "辅助功能", "icon": "♿"},
    "kTCCServiceFullDiskAccess": {"label": "完全磁盘访问", "icon": "💾"},
}

# 长期未使用阈值（天）
DEFAULT_IDLE_DAYS = 30

# Big Sur 之后 auth_value 取代了 allowed
AUTH_ALLOWED = {2, 3, 4, 7, 9}  # 含 limited 等"部分允许"状态

# ---------------- 工具函数 ----------------

def color(text, code):
    if sys.stdout.isatty():
        return f"\033[{code}m{text}\033[0m"
    return text

def red(s): return color(s, 31)
def green(s): return color(s, 32)
def yellow(s): return color(s, 33)
def cyan(s): return color(s, 36)
def bold(s): return color(s, 1)


def fmt_ts(ts):
    if not ts or ts <= 0:
        return "未知"
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def bundle_to_path(bundle_id):
    """根据 bundle id 反查 .app 路径。"""
    try:
        out = subprocess.check_output(
            ["mdfind", f"kMDItemCFBundleIdentifier == '{bundle_id}'"],
            stderr=subprocess.DEVNULL,
        ).decode().strip().splitlines()
        return out[0] if out else None
    except Exception:
        return None


def get_last_used(app_path):
    """通过 Spotlight 元数据获取应用最后使用时间。"""
    if not app_path or not os.path.exists(app_path):
        return None
    try:
        out = subprocess.check_output(
            ["mdls", "-raw", "-name", "kMDItemLastUsedDate", app_path],
            stderr=subprocess.DEVNULL,
        ).decode().strip()
        if out in ("(null)", ""):
            return None
        # 格式 "2025-08-12 09:12:33 +0000"
        from datetime import datetime as _dt
        for fmt in ("%Y-%m-%d %H:%M:%S %z", "%Y-%m-%d %H:%M:%S"):
            try:
                return _dt.strptime(out, fmt)
            except ValueError:
                continue
    except Exception:
        return None
    return None


# ---------------- 核心逻辑 ----------------

def detect_schema(conn):
    """返回 TCC 版本（'legacy' 或 'modern'）。"""
    cur = conn.execute("PRAGMA table_info(access)")
    cols = {row[1] for row in cur}
    if "auth_value" in cols:
        return "modern"
    return "legacy"


def load_tcc(db_path):
    """读取 TCC.db，返回 (version, rows)。若无法访问返回 None。"""
    if not os.path.exists(db_path):
        return None, []
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    except sqlite3.OperationalError as e:
        print(yellow(f"[!] 无法打开 {db_path}: {e}"), file=sys.stderr)
        return None, []
    try:
        version = detect_schema(conn)
        if version == "modern":
            q = ("SELECT service, client, client_type, auth_value, auth_reason, "
                 "flags, last_modified FROM access")
        else:
            q = ("SELECT service, client, client_type, allowed, prompt_count, "
                 "flags, last_modified FROM access")
        try:
            rows = conn.execute(q).fetchall()
        except sqlite3.OperationalError as e:
            print(yellow(f"[!] 查询 {db_path} 失败: {e}"), file=sys.stderr)
            return None, []
        return version, rows
    finally:
        conn.close()


def parse_record(version, row):
    """将数据库行转成统一 dict。"""
    (service, client, client_type,
     auth_value, auth_reason, flags, last_modified) = row
    if version == "modern":
        allowed = int(auth_value) in AUTH_ALLOWED
        state = int(auth_value)
    else:
        allowed = bool(int(auth_value))
        state = int(auth_value)
    return {
        "service": service,
        "client": client,
        "client_type": "bundle" if int(client_type) == 0 else "path",
        "allowed": allowed,
        "state": state,
        "flags": int(flags) if flags is not None else 0,
        "last_modified": int(last_modified) if last_modified else 0,
    }


def scan(idle_days=DEFAULT_IDLE_DAYS, include_denied=False):
    user_tcc = Path.home() / "Library/Application Support/com.apple.TCC/TCC.db"
    system_tcc = Path("/Library/Application Support/com.apple.TCC/TCC.db")

    all_records = []
    sources = []
    for label, path in (("用户", user_tcc), ("系统", system_tcc)):
        ver, rows = load_tcc(path)
        if not ver:
            continue
        sources.append(f"{label} TCC ({ver})")
        for r in rows:
            rec = parse_record(ver, r)
            rec["source"] = label
            all_records.append(rec)

    if not all_records:
        print(red("[!] 未能读取任何 TCC 数据库。请为终端/IDE 开启 '完全磁盘访问'，然后重试。"))
        sys.exit(1)

    # 按 (service, client) 去重，系统库优先
    seen = {}
    for rec in all_records:
        key = (rec["service"], rec["client"])
        if key in seen:
            # 合并：只要一个源允许就算允许；last_modified 取新
            prev = seen[key]
            prev["allowed"] = prev["allowed"] or rec["allowed"]
            prev["last_modified"] = max(prev["last_modified"], rec["last_modified"])
            if rec["source"] == "系统":
                prev["source"] = rec["source"]
        else:
            seen[key] = rec

    records = list(seen.values())

    # 只保留已授权且是我们关注的服务
    target = [r for r in records
              if r["allowed"] and r["service"] in SERVICES]
    if include_denied:
        target = [r for r in records if r["service"] in SERVICES]

    # 补充 last_used 信息
    for r in target:
        if r["client_type"] == "bundle":
            app_path = bundle_to_path(r["client"])
        else:
            app_path = r["client"] if os.path.exists(r["client"]) else None
        r["app_path"] = app_path
        r["last_used"] = get_last_used(app_path)

    return target, sources


# ---------------- 输出 ----------------

def print_report(records, idle_days):
    print()
    print(bold("=" * 72))
    print(bold("  macOS 隐私体检报告"))
    print(bold("=" * 72))
    print(f"  扫描时间 : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  闲置阈值 : {idle_days} 天")
    print()

    # 按服务归类
    by_service = {}
    for r in records:
        by_service.setdefault(r["service"], []).append(r)

    total = len(records)
    idle_count = 0

    for svc in sorted(by_service):
        info = SERVICES.get(svc, {"label": svc, "icon": "•"})
        print(bold(f"{info['icon']} {info['label']} ({svc})"))
        print("-" * 72)

        for r in sorted(by_service[svc], key=lambda x: x["client"].lower()):
            client = r["client"]
            # 标记闲置
            used = r.get("last_used")
            idle_flag = ""
            if used is not None:
                delta = datetime.now(used.tzinfo) - used
                days = delta.days
                if days >= idle_days:
                    idle_flag = red(f" [闲置 {days} 天]")
                    idle_count += 1
            elif r.get("last_modified"):
                # 没有使用记录，但授权时间已很久远
                age_days = (datetime.now().timestamp() - r["last_modified"]) // 86400
                if age_days >= idle_days:
                    idle_flag = yellow(f" [授权 {int(age_days)} 天, 无使用记录]")
                    idle_count += 1

            last_used_str = used.strftime("%Y-%m-%d") if used else "未知"
            path_str = f"  @ {r['app_path']}" if r.get("app_path") else ""

            print(f"  • {client}  {idle_flag}")
            print(f"      最后使用: {last_used_str}  "
                  f"授权变更: {fmt_ts(r['last_modified'])}")
            if path_str:
                print(f"      路径: {path_str}")
        print()

    # 总结
    print(bold("=" * 72))
    print(bold("  汇总"))
    print(bold("=" * 72))
    print(f"  已授权项目 : {total}")
    print(f"  疑似闲置   : {red(str(idle_count))}")
    print()

    # 建议回收
    if idle_count > 0:
        print(bold("💡 建议回收以下权限:"))
        print("-" * 72)
        for r in records:
            used = r.get("last_used")
            svc = SERVICES.get(r["service"], {})
            label = svc.get("label", r["service"])
            if used is not None:
                days = (datetime.now(used.tzinfo) - used).days
                if days >= idle_days:
                    print(f"  • {label}  ← {r['client']}  ({days} 天未使用)")
            elif r.get("last_modified"):
                age = int((datetime.now().timestamp() - r["last_modified"]) // 86400)
                if age >= idle_days:
                    print(f"  • {label}  ← {r['client']}  "
                          f"(授权 {age} 天, 未见使用记录)")
        print()
        print(cyan("回收方法: 系统设置 → 隐私与安全性 → 对应类别 → 关闭 App 的开关。"))
    else:
        print(green("👍 未发现明显的闲置权限。"))

    print()


# ---------------- CLI ----------------

def main():
    parser = argparse.ArgumentParser(
        description="macOS 隐私体检工具：扫描 App 权限并识别长期未用但仍保留权限的 App。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "-d", "--days", type=int, default=DEFAULT_IDLE_DAYS,
        help=f"闲置阈值（天），默认 {DEFAULT_IDLE_DAYS}",
    )
    parser.add_argument(
        "--all", action="store_true",
        help="同时显示已拒绝/未授权的条目",
    )
    parser.add_argument(
        "--json", action="store_true",
        help="以 JSON 格式输出（便于管道或二次处理）",
    )
    args = parser.parse_args()

    records, sources = scan(idle_days=args.days, include_denied=args.all)

    if args.json:
        data = []
        for r in records:
            used = r.get("last_used")
            data.append({
                "service": r["service"],
                "service_label": SERVICES.get(r["service"], {}).get("label"),
                "client": r["client"],
                "client_type": r["client_type"],
                "allowed": r["allowed"],
                "app_path": r.get("app_path"),
                "last_used": used.isoformat() if used else None,
                "last_modified": r["last_modified"],
                "source": r["source"],
            })
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return

    print(f"数据源 : {', '.join(sources)}")
    print_report(records, args.days)


if __name__ == "__main__":
    main()
