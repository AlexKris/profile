#!/usr/bin/env bash
set -o errexit
set -o nounset
set -o pipefail

# Netflix Unlock Check & Auto IP Rotation Management Script

SCRIPT_VERSION="3.0"
SCRIPT_NAME="nf-check"
WORK_DIR="$HOME/.nf_check"
META_FILE="$WORK_DIR/config.env"
LEGACY_EXEC_SCRIPT="$HOME/.local/bin/${SCRIPT_NAME}-exec.sh"

show_usage() {
    cat <<EOF
Netflix 检测管理脚本 v${SCRIPT_VERSION}

Usage: $0 <COMMAND> [OPTIONS]

Commands:
  install   安装或更新 Netflix 检测服务（创建执行脚本并配置定时任务）
  run       手动执行一次 Netflix 检测
  remove    移除 Netflix 检测服务（删除定时任务、执行脚本及状态缓存）
  status    查看 Netflix 检测服务状态

Install Options:
  -u URL       更换 IP 的 API 接口 URL（与 -s 互斥，须以 http:// 或 https:// 开头）
  -s SCRIPT    更换 IP 的本地脚本路径（与 -u 互斥）
  -v VM        服务器标识名称 (必需)
  -i INTERVAL  定时检测间隔(分钟): 1-59 或 60 的整数倍(最大 1440), 默认: 30
  -w COOLDOWN  更换 IP 冷却时间(分钟): 0-1440, 默认: 0 (不启用)
  -d DIR       执行脚本安装目录, 默认: ~/.local/bin
  -b BOT_TOKEN Telegram Bot Token (可选, 需与 -c 同时提供)
  -c CHAT_ID   Telegram Chat ID (可选, 需与 -b 同时提供)
  -4           使用 IPv4 检测 (默认)
  -6           使用 IPv6 检测

Run / Remove / Status Options:
  -n           仅检测状态，不触发换 IP (仅 run 可用)
  -d DIR       指定安装目录 (可选, 仅在旧版无元数据时兜底查找)

Examples:
  $0 install -u "https://api.example.com/change-ip" -v "Server01"
  $0 install -s "/path/to/change-ip.sh" -v "Server01" -w 15
  $0 install -u "https://api.example.com/change-ip" -v "Server01" -b bot_token -c chat_id
  $0 run
  $0 status
  $0 remove
EOF
    exit 1
}

run_privileged() {
    if [ "$(id -u)" -eq 0 ]; then
        "$@"
    elif command -v sudo >/dev/null 2>&1; then
        sudo "$@"
    else
        return 1
    fi
}

get_file_mtime() {
    local file="$1"
    if [ ! -e "$file" ]; then
        printf '未知'
        return 0
    fi
    if stat -c '%y' "$file" >/dev/null 2>&1; then
        stat -c '%y' "$file" 2>/dev/null | cut -d. -f1
    elif stat -f '%Sm' -t '%Y-%m-%d %H:%M:%S' "$file" >/dev/null 2>&1; then
        stat -f '%Sm' -t '%Y-%m-%d %H:%M:%S' "$file" 2>/dev/null
    else
        printf '未知'
    fi
}

format_epoch() {
    local ts="$1"
    if ! [[ "$ts" =~ ^[0-9]+$ ]] || [ "$ts" -le 0 ]; then
        printf '未知'
        return 0
    fi
    if date -d "@${ts}" "+%Y-%m-%d %H:%M:%S" >/dev/null 2>&1; then
        date -d "@${ts}" "+%Y-%m-%d %H:%M:%S"
    elif date -r "${ts}" "+%Y-%m-%d %H:%M:%S" >/dev/null 2>&1; then
        date -r "${ts}" "+%Y-%m-%d %H:%M:%S"
    else
        printf '%s' "$ts"
    fi
}

emit_ip_helpers() {
    cat <<'IP_EOF'
is_valid_ipv4() {
    local ip="$1"
    [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    local IFS='.'
    local octets=()
    read -r -a octets <<< "$ip"
    local o
    for o in "${octets[@]}"; do
        [[ $((10#$o)) -le 255 ]] || return 1
    done
    return 0
}

is_valid_ipv6() {
    local ip="$1"
    [[ ${#ip} -le 45 ]] || return 1
    [[ "$ip" =~ ^[0-9a-fA-F:]+$ ]] || return 1
    [[ "$ip" == *:* ]] || return 1
    [[ "$ip" != *:::* ]] || return 1

    local after_dc="${ip#*::}"
    if [[ "$after_dc" != "$ip" ]] && [[ "$after_dc" == *::* ]]; then
        return 1
    fi
    [[ "$ip" =~ ^:[^:] ]] && return 1
    [[ "$ip" =~ [^:]:$ ]] && return 1

    local IFS=':'
    local groups=()
    read -r -a groups <<< "$ip"
    local non_empty=0 g
    for g in ${groups[@]+"${groups[@]}"}; do
        [[ ${#g} -le 4 ]] || return 1
        [ -n "$g" ] && non_empty=$((non_empty + 1))
    done
    if [[ "$after_dc" == "$ip" ]]; then
        [[ "$non_empty" -eq 8 ]] || return 1
    else
        [[ "$non_empty" -ge 1 && "$non_empty" -le 7 ]] || return 1
    fi
    return 0
}

fetch_public_ip() {
    local ip_ver="$1"
    local quiet="${2:-false}"
    local services=()
    local curl_flag="-4"

    if [ "$ip_ver" = "6" ]; then
        services=(
            "https://api64.ipify.org"
            "https://ipv6.icanhazip.com"
            "https://ident.me"
            "https://ifconfig.me"
        )
        curl_flag="-6"
    else
        services=(
            "https://api.ipify.org"
            "https://ipv4.icanhazip.com"
            "https://ident.me"
            "https://ifconfig.me"
        )
    fi

    local service ip
    for service in "${services[@]}"; do
        ip=$(curl "$curl_flag" -fsSL --connect-timeout 5 --max-time 10 "$service" 2>/dev/null | tr -d '[:space:]' || true)
        if [ -z "$ip" ]; then
            continue
        fi
        if [ "$ip_ver" = "6" ]; then
            if is_valid_ipv6 "$ip"; then
                printf '%s' "$ip"
                return 0
            fi
        else
            if is_valid_ipv4 "$ip"; then
                printf '%s' "$ip"
                return 0
            fi
        fi
        if [ "$quiet" != "true" ]; then
            printf '%s: 警告: %s 返回了无效的 IP 格式: %.80s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$service" "$ip" >&2
        fi
    done
    return 1
}
IP_EOF
}
eval "$(emit_ip_helpers)"

build_cron_schedule() {
    local interval="$1"
    if [ "$interval" -eq 1 ]; then
        printf '* * * * *'
    elif [ "$interval" -lt 60 ]; then
        printf '*/%s * * * *' "$interval"
    elif [ "$interval" -eq 60 ]; then
        printf '0 * * * *'
    elif [ "$interval" -eq 1440 ]; then
        printf '0 0 * * *'
    else
        printf '0 */%s * * *' "$((interval / 60))"
    fi
}

select_log_file() {
    local preferred="/var/log/nf_check.log"
    if ( : >> "$preferred" ) 2>/dev/null; then
        printf '%s' "$preferred"
    else
        (
            umask 077
            mkdir -p "$WORK_DIR"
        )
        printf '%s' "$WORK_DIR/nf_check.log"
    fi
}

install_cron_service() {
    echo "正在检测系统类型并安装 cron..."

    if command -v apt-get >/dev/null 2>&1; then
        echo "检测到 Debian/Ubuntu 系统，使用 apt 安装 cron"
        if run_privileged env DEBIAN_FRONTEND=noninteractive apt-get update </dev/null >/dev/null 2>&1 &&
            run_privileged env DEBIAN_FRONTEND=noninteractive apt-get install -y cron </dev/null >/dev/null 2>&1; then
            run_privileged systemctl enable cron >/dev/null 2>&1 || true
            run_privileged systemctl start cron >/dev/null 2>&1 || run_privileged service cron start >/dev/null 2>&1 || true
            return 0
        fi
    elif command -v dnf >/dev/null 2>&1; then
        echo "检测到 Fedora/RHEL 8+ 系统，使用 dnf 安装 cronie"
        if run_privileged dnf install -y cronie >/dev/null 2>&1; then
            run_privileged systemctl enable crond >/dev/null 2>&1 || true
            run_privileged systemctl start crond >/dev/null 2>&1 || true
            return 0
        fi
    elif command -v yum >/dev/null 2>&1; then
        echo "检测到 RHEL/CentOS 系统，使用 yum 安装 cronie"
        if run_privileged yum install -y cronie >/dev/null 2>&1; then
            run_privileged systemctl enable crond >/dev/null 2>&1 || true
            run_privileged systemctl start crond >/dev/null 2>&1 || true
            return 0
        fi
    elif command -v pacman >/dev/null 2>&1; then
        echo "检测到 Arch Linux 系统，使用 pacman 安装 cronie"
        if run_privileged pacman -S --noconfirm cronie >/dev/null 2>&1; then
            run_privileged systemctl enable cronie >/dev/null 2>&1 || true
            run_privileged systemctl start cronie >/dev/null 2>&1 || true
            return 0
        fi
    elif command -v apk >/dev/null 2>&1; then
        echo "检测到 Alpine Linux 系统，使用 apk 安装 dcron"
        if run_privileged apk add --no-cache dcron >/dev/null 2>&1; then
            run_privileged rc-update add dcron default >/dev/null 2>&1 || true
            run_privileged rc-service dcron start >/dev/null 2>&1 || true
            return 0
        fi
    elif command -v zypper >/dev/null 2>&1; then
        echo "检测到 openSUSE 系统，使用 zypper 安装 cron"
        if run_privileged zypper install -y cron >/dev/null 2>&1; then
            run_privileged systemctl enable cron >/dev/null 2>&1 || true
            run_privileged systemctl start cron >/dev/null 2>&1 || true
            return 0
        fi
    else
        echo "无法识别包管理器，请手动安装 cron 服务"
        return 1
    fi

    echo "cron 安装失败，请检查管理员权限或网络连接"
    return 1
}

is_cron_running() {
    if [[ "${OSTYPE:-}" == darwin* ]]; then
        return 0
    fi
    if (command -v systemctl >/dev/null 2>&1 && (
            systemctl is-active --quiet crond 2>/dev/null ||
            systemctl is-active --quiet cron 2>/dev/null ||
            systemctl is-active --quiet cronie 2>/dev/null
        )) ||
        (command -v service >/dev/null 2>&1 && service cron status >/dev/null 2>&1) ||
        (command -v rc-service >/dev/null 2>&1 && rc-service dcron status >/dev/null 2>&1) ||
        pgrep -x cron >/dev/null 2>&1 ||
        pgrep -x crond >/dev/null 2>&1 ||
        pgrep -x dcron >/dev/null 2>&1; then
        return 0
    fi
    return 1
}

start_cron_service() {
    if run_privileged systemctl start crond >/dev/null 2>&1 ||
        run_privileged systemctl start cron >/dev/null 2>&1 ||
        run_privileged systemctl start cronie >/dev/null 2>&1 ||
        run_privileged service cron start >/dev/null 2>&1 ||
        run_privileged rc-service dcron start >/dev/null 2>&1; then
        return 0
    fi
    return 1
}

remove_cron_matching() {
    local pattern="$1"
    command -v crontab >/dev/null 2>&1 || return 1

    local current_cron=""
    current_cron=$(crontab -l 2>/dev/null || true)
    [ -n "$current_cron" ] || return 1

    if ! printf '%s\n' "$current_cron" | grep -F "$pattern" >/dev/null 2>&1; then
        return 1
    fi

    local filtered_cron=""
    filtered_cron=$(printf '%s\n' "$current_cron" | grep -v -F "$pattern" || true)
    if [ -n "$filtered_cron" ]; then
        printf '%s\n' "$filtered_cron" | crontab -
    else
        crontab -r 2>/dev/null || printf '' | crontab -
    fi
    return 0
}

setup_cron_with_checks() {
    local exec_script="$1"
    local interval="$2"
    local log_file="$3"

    if ! command -v crontab >/dev/null 2>&1; then
        echo "检测到系统未安装 cron 服务，尝试自动安装..."
        if ! install_cron_service; then
            return 1
        fi
        echo "✓ cron 服务安装成功"
    fi

    if ! is_cron_running; then
        echo "检测到 cron 服务未运行，尝试启动..."
        if start_cron_service; then
            echo "✓ cron 服务启动成功"
        else
            echo "警告: 无法自动启动 cron 服务，请检查 crond/cron 守护进程状态"
        fi
    fi

    local schedule
    schedule=$(build_cron_schedule "$interval")
    local marker="# [${SCRIPT_NAME}]"
    local cron_cmd="${schedule} \"${exec_script}\" >> \"${log_file}\" 2>&1 ${marker}"

    local current_cron=""
    current_cron=$(crontab -l 2>/dev/null || true)
    local filtered_cron=""
    if [ -n "$current_cron" ]; then
        filtered_cron=$(printf '%s\n' "$current_cron" | grep -v -F "$marker" | grep -v -F "$exec_script" || true)
    fi

    local new_cron
    if [ -n "$filtered_cron" ]; then
        new_cron=$(printf '%s\n%s' "$filtered_cron" "$cron_cmd")
    else
        new_cron="$cron_cmd"
    fi

    if printf '%s\n' "$new_cron" | crontab - 2>/dev/null; then
        echo "cron 定时任务: 每 $interval 分钟执行一次"
        echo "日志文件: $log_file"
        return 0
    fi
    return 1
}

create_systemd_timer() {
    local exec_script="$1"
    local interval="$2"
    local service_name="$3"

    local user_systemd_dir="$HOME/.config/systemd/user"
    if ! mkdir -p "$user_systemd_dir" 2>/dev/null; then
        echo "错误: 无法创建 systemd 用户目录"
        return 1
    fi

    cat > "$user_systemd_dir/${service_name}.service" <<EOF
[Unit]
Description=${service_name} Netflix unlock check service
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart="${exec_script}"
StandardOutput=journal
StandardError=journal
Environment="HOME=${HOME}"
EOF

    cat > "$user_systemd_dir/${service_name}.timer" <<EOF
[Unit]
Description=${service_name} Netflix unlock check timer

[Timer]
OnBootSec=1min
OnUnitActiveSec=${interval}min
Persistent=true

[Install]
WantedBy=timers.target
EOF

    if systemctl --user daemon-reload 2>/dev/null &&
        systemctl --user enable --now "${service_name}.timer" 2>/dev/null; then
        echo "systemd timer 已创建并启动: ${service_name}.timer"
        if command -v loginctl >/dev/null 2>&1; then
            local linger
            linger=$(loginctl show-user "${USER:-$(id -un)}" -p Linger --value 2>/dev/null || true)
            if [ "$linger" = "no" ]; then
                loginctl enable-linger "${USER:-$(id -un)}" >/dev/null 2>&1 ||
                    run_privileged loginctl enable-linger "${USER:-$(id -un)}" >/dev/null 2>&1 || true
                linger=$(loginctl show-user "${USER:-$(id -un)}" -p Linger --value 2>/dev/null || true)
                if [ "$linger" = "no" ]; then
                    echo "提示: 当前用户未开启 systemd linger，退出 SSH 后 timer 可能暂停；建议执行: sudo loginctl enable-linger ${USER:-$(id -un)}"
                fi
            fi
        fi
        return 0
    fi

    echo "错误: systemd timer 启动失败"
    return 1
}

remove_systemd_timer() {
    local service_name="$1"
    command -v systemctl >/dev/null 2>&1 || return 1

    local removed_any=false
    if systemctl --user is-enabled "${service_name}.timer" >/dev/null 2>&1 ||
        systemctl --user is-active "${service_name}.timer" >/dev/null 2>&1; then
        systemctl --user disable --now "${service_name}.timer" >/dev/null 2>&1 || true
        echo "已停止并禁用 systemd timer: ${service_name}.timer"
        removed_any=true
    fi

    local user_systemd_dir="$HOME/.config/systemd/user"
    local removed_unit=false
    if [ -f "$user_systemd_dir/${service_name}.service" ]; then
        rm -f "$user_systemd_dir/${service_name}.service"
        removed_unit=true
    fi
    if [ -f "$user_systemd_dir/${service_name}.timer" ]; then
        rm -f "$user_systemd_dir/${service_name}.timer"
        removed_unit=true
    fi
    if [ "$removed_unit" = "true" ]; then
        systemctl --user daemon-reload >/dev/null 2>&1 || true
        echo "已删除 systemd 单元文件: ${service_name}"
        removed_any=true
    fi
    [ "$removed_any" = "true" ]
}

show_manual_setup_guide() {
    local exec_script="$1"
    local interval="$2"
    local service_name="$3"
    local log_file="$4"
    local schedule
    schedule=$(build_cron_schedule "$interval")

    cat <<EOF

==================== 手动配置指南 ====================

方案1: 手动添加 cron 任务（推荐）
  运行: crontab -e
  添加: ${schedule} "${exec_script}" >> "${log_file}" 2>&1

方案2: 创建 systemd 用户 timer
  单元目录: ~/.config/systemd/user/${service_name}.{service,timer}
  启用命令: systemctl --user enable --now ${service_name}.timer

======================================================
EOF
}

setup_scheduler() {
    local exec_script="$1"
    local interval="$2"
    local service_name="$3"
    local log_file="$4"

    echo "正在设置定时任务..."
    if setup_cron_with_checks "$exec_script" "$interval" "$log_file"; then
        remove_systemd_timer "$service_name" || true
        echo "✓ cron 定时任务设置成功"
        return 0
    fi

    echo "cron 设置失败，尝试 systemd user timer..."
    if command -v systemctl >/dev/null 2>&1 && systemctl --user list-timers >/dev/null 2>&1; then
        if create_systemd_timer "$exec_script" "$interval" "$service_name"; then
            echo "✓ systemd timer 设置成功"
            return 0
        fi
    fi

    echo "⚠️  无法自动设置定时任务，请手动配置："
    show_manual_setup_guide "$exec_script" "$interval" "$service_name" "$log_file"
    return 1
}

create_execution_script() {
    local install_dir="$1"
    local change_method="$2"
    local change_target="$3"
    local vm_name="$4"
    local ipv="$5"
    local cooldown_minutes="$6"
    local bot_token="$7"
    local chat_id="$8"
    local log_file="$9"
    local exec_script="${10:-$install_dir/${SCRIPT_NAME}-exec.sh}"

    (
        umask 077
        {
            cat <<'HEADER'
#!/usr/bin/env bash
set -o errexit
set -o nounset
set -o pipefail

# Netflix Unlock Check Execution Script (Auto-generated)
HEADER
            printf 'IPv=%q\n' "$ipv"
            printf 'CHANGE_METHOD=%q\n' "$change_method"
            printf 'CHANGE_TARGET=%q\n' "$change_target"
            printf 'VM=%q\n' "$vm_name"
            printf 'COOLDOWN_MINUTES=%q\n' "$cooldown_minutes"
            printf 'TG_BOT_TOKEN=%q\n' "$bot_token"
            printf 'TG_CHAT_ID=%q\n' "$chat_id"
            printf 'LOG_FILE=%q\n' "$log_file"
            echo ""
            emit_ip_helpers

            cat <<'BODY'
UA_BROWSER="Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0"
WORK_DIR="$HOME/.nf_check"
APP_LOG="$WORK_DIR/ip.txt"
LAST_CHANGE_FILE="$WORK_DIR/.last_ip_change"
LAST_STATUS_FILE="$WORK_DIR/.last_status"
LOCK_DIR=""
CURRENT_IP=""
PREV_STATUS=""
CHECK_ONLY="false"

OPTIND=1
while getopts ":n" opts; do
    case "${opts}" in
        n) CHECK_ONLY="true" ;;
        *) ;;
    esac
done

log_msg() {
    printf '%s %s %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$VM" "$1" | tee -a "$APP_LOG"
}

cleanup_runtime() {
    if [ -n "$LOCK_DIR" ] && [ -d "$LOCK_DIR" ]; then
        rm -rf "$LOCK_DIR" 2>/dev/null || true
    fi
}

acquire_process_lock() {
    if command -v flock >/dev/null 2>&1; then
        exec 200>"$WORK_DIR/.nf_check.lock"
        if ! flock -n 200; then
            log_msg "另一个实例正在运行，跳过本次执行"
            return 1
        fi
        return 0
    fi

    local lock_path="$WORK_DIR/.nf_check.lockdir"
    if ! mkdir "$lock_path" 2>/dev/null; then
        local old_pid=""
        [ -f "$lock_path/pid" ] && old_pid=$(cat "$lock_path/pid" 2>/dev/null || true)
        if [[ "$old_pid" =~ ^[0-9]+$ ]] && kill -0 "$old_pid" 2>/dev/null; then
            log_msg "另一个实例 (PID $old_pid) 正在运行，跳过本次执行"
            return 1
        fi
        rm -rf "$lock_path" 2>/dev/null || true
        if ! mkdir "$lock_path" 2>/dev/null; then
            log_msg "另一个实例正在运行，跳过本次执行"
            return 1
        fi
    fi
    printf '%s\n' "$$" > "$lock_path/pid"
    LOCK_DIR="$lock_path"
    trap cleanup_runtime EXIT
    return 0
}

rotate_log_in_place() {
    local target_log="$1"
    local max_lines="${2:-2000}"
    local keep_lines="${3:-1000}"

    [ -f "$target_log" ] || return 0
    local current_lines
    current_lines=$(wc -l < "$target_log" 2>/dev/null | tr -d '[:space:]' || echo 0)
    [[ "$current_lines" =~ ^[0-9]+$ ]] || return 0
    [ "$current_lines" -gt "$max_lines" ] || return 0

    local tmp_file="$WORK_DIR/.log_rotate.tmp.$$"
    if tail -n "$keep_lines" "$target_log" > "$tmp_file" 2>/dev/null; then
        if cat "$tmp_file" > "$target_log" 2>/dev/null; then
            printf '%s %s 日志已轮转，从 %s 行压缩至 %s 行\n' \
                "$(date '+%Y-%m-%d %H:%M:%S')" "$VM" "$current_lines" "$keep_lines" >> "$target_log"
        fi
    fi
    rm -f "$tmp_file" 2>/dev/null || true
}

send_telegram_message() {
    local message="$1"
    local success="${2:-true}"

    if [ -z "$TG_BOT_TOKEN" ] || [ -z "$TG_CHAT_ID" ]; then
        return 0
    fi

    local emoji="✅"
    [ "$success" = "false" ] && emoji="❌"

    local full_message="${emoji} Netflix 检测通知

🖥️ 服务器: ${VM}
📍 当前IP: ${CURRENT_IP:-未知}
⏰ 时间: $(date '+%Y-%m-%d %H:%M:%S')

📝 消息: ${message}"

    if ! curl -fsSL --connect-timeout 5 --max-time 10 \
        -X POST "https://api.telegram.org/bot${TG_BOT_TOKEN}/sendMessage" \
        --data-urlencode "chat_id=${TG_CHAT_ID}" \
        --data-urlencode "text=${full_message}" \
        >/dev/null 2>&1; then
        printf '%s %s 警告: Telegram 通知发送失败，请检查 Bot Token、Chat ID 及网络连通性\n' \
            "$(date '+%Y-%m-%d %H:%M:%S')" "$VM" >&2
    fi
}

get_last_status() {
    if [ -f "$LAST_STATUS_FILE" ]; then
        tr -d '[:space:]' < "$LAST_STATUS_FILE" 2>/dev/null || true
    fi
}

set_last_status() {
    local status="$1"
    (
        umask 077
        printf '%s\n' "$status" > "${LAST_STATUS_FILE}.tmp.$$"
        mv -f "${LAST_STATUS_FILE}.tmp.$$" "$LAST_STATUS_FILE"
    )
}

notify_failure_once() {
    local fail_state="$1"
    local message="$2"
    if [ "${NF_INSTALL_TEST:-0}" = "1" ] || [ "$PREV_STATUS" != "$fail_state" ]; then
        send_telegram_message "$message" "false"
    fi
    if [ "${NF_INSTALL_TEST:-0}" != "1" ]; then
        set_last_status "$fail_state"
    fi
}

trigger_ddns_sync() {
    local target_type="A"
    [ "$IPv" = "6" ] && target_type="AAAA"

    local ddns_dir="$HOME/.ddns"
    local instances_dir="$ddns_dir/instances"
    local triggered=false

    if [ -d "$instances_dir" ]; then
        local env_file
        for env_file in "$instances_dir"/*.env; do
            [ -f "$env_file" ] || continue
            local ddns_info=""
            ddns_info=$(
                META_EXEC_SCRIPT="" META_RECORD_TYPE="" META_FQDN=""
                # shellcheck disable=SC1090
                source "$env_file" 2>/dev/null || exit 0
                if [ "$META_RECORD_TYPE" = "$target_type" ] && [ -n "$META_EXEC_SCRIPT" ]; then
                    printf '%s\t%s\n' "$META_FQDN" "$META_EXEC_SCRIPT"
                fi
            )
            [ -n "$ddns_info" ] || continue
            local ddns_fqdn="${ddns_info%%$'\t'*}"
            local ddns_exec="${ddns_info#*$'\t'}"
            if [ -x "$ddns_exec" ]; then
                triggered=true
                log_msg "联动触发 DDNS 更新: ${ddns_fqdn} (${target_type})"
                if ! "$ddns_exec" 200>&-; then
                    log_msg "警告: 联动 DDNS 更新失败: ${ddns_fqdn} (${target_type})"
                fi
            fi
        done
    fi

    if [ "$triggered" = "false" ] && [ -x "$HOME/.local/bin/cf-ddns-exec.sh" ]; then
        local legacy_type
        legacy_type=$(sed -n 's/^CFRECORD_TYPE=//p' "$HOME/.local/bin/cf-ddns-exec.sh" 2>/dev/null | head -1 | tr -d "\"'" || echo "A")
        if [ "${legacy_type:-A}" = "$target_type" ]; then
            log_msg "联动触发旧版 DDNS 更新 (${target_type})"
            if ! "$HOME/.local/bin/cf-ddns-exec.sh" 200>&-; then
                log_msg "警告: 联动旧版 DDNS 更新失败"
            fi
        fi
    fi
}

check_nf_title() {
    local title_id="$1"
    local raw code eff_url
    raw=$(curl "-${IPv}" -sSL -A "${UA_BROWSER}" \
        --connect-timeout 5 --max-time 10 \
        -o /dev/null -w '%{http_code} %{url_effective}' \
        "https://www.netflix.com/title/${title_id}" 2>/dev/null || true)
    code="${raw%% *}"
    eff_url=""
    [[ "$raw" == *" "* ]] && eff_url="${raw#* }"

    if ! [[ "$code" =~ ^[0-9]{3}$ ]]; then
        printf '000'
        return 0
    fi
    if [ "$code" = "200" ] && [ -n "$eff_url" ] && [[ "$eff_url" != *"/title/${title_id}"* ]]; then
        printf '403'
        return 0
    fi
    printf '%s' "$code"
}

# Returns "<state>:<http_code>" where state is unlocked | blocked | error
check_nf_unlock() {
    local code1
    code1=$(check_nf_title "70143836")
    if [ "$code1" = "200" ]; then
        printf 'unlocked:200'
        return 0
    fi
    if [ "$code1" = "403" ]; then
        printf 'blocked:403'
        return 0
    fi
    if [ "$code1" = "404" ]; then
        # Secondary non-original title check to avoid single-title regional licensing drift
        local code2
        code2=$(check_nf_title "81280792")
        if [ "$code2" = "200" ]; then
            printf 'unlocked:200'
        elif [ "$code2" = "404" ] || [ "$code2" = "403" ]; then
            printf 'blocked:%s' "$code2"
        else
            printf 'error:%s' "$code2"
        fi
        return 0
    fi
    printf 'error:%s' "$code1"
}

trigger_ip_change() {
    local change_result=""
    if [ "$CHANGE_METHOD" = "script" ]; then
        if [ ! -f "$CHANGE_TARGET" ] || [ ! -x "$CHANGE_TARGET" ]; then
            log_msg "更换 IP 脚本不存在或无执行权限: ${CHANGE_TARGET}"
            notify_failure_once "change_error" "更换 IP 脚本不存在或无执行权限: ${CHANGE_TARGET}"
            return 1
        fi
        log_msg "开始执行更换 IP 脚本: ${CHANGE_TARGET}"
        if change_result=$("$CHANGE_TARGET" 200>&- 2>&1); then
            log_msg "更换 IP 脚本执行完成${change_result:+: $change_result}"
            return 0
        else
            log_msg "执行更换 IP 脚本失败${change_result:+: $change_result}"
            notify_failure_once "change_error" "执行更换 IP 脚本失败${change_result:+: $change_result}"
            return 1
        fi
    fi

    local masked_url
    masked_url=$(printf '%s' "${CHANGE_TARGET%%\?*}" | sed 's|\(://\)[^/@]*@|\1***@|')
    [[ "$CHANGE_TARGET" == *\?* ]] && masked_url="${masked_url}?***"
    log_msg "开始调用更换 IP 接口: ${masked_url}"
    local retry=0 max_retries=3
    local tmp_body="$WORK_DIR/.api_body.$$"
    local tmp_err="$WORK_DIR/.api_err.$$"

    while [ "$retry" -lt "$max_retries" ]; do
        retry=$((retry + 1))
        log_msg "调用更换 IP 接口 (第 ${retry}/${max_retries} 次尝试)"

        local http_code=""
        http_code=$(curl -sSL --max-redirs 5 --connect-timeout 10 --max-time 30 \
            -o "$tmp_body" -w '%{http_code}' "${CHANGE_TARGET}" 2>"$tmp_err" || true)
        local body_text=""
        [ -f "$tmp_body" ] && body_text=$(head -c 500 "$tmp_body" 2>/dev/null || true)
        local err_text=""
        [ -f "$tmp_err" ] && err_text=$(head -c 500 "$tmp_err" 2>/dev/null || true)
        rm -f "$tmp_body" "$tmp_err" 2>/dev/null || true

        if [[ "$http_code" =~ ^2[0-9]{2}$ ]]; then
            log_msg "API 调用成功 (HTTP ${http_code})${body_text:+: $body_text}"
            return 0
        fi

        if [ -n "$http_code" ] && [ "$http_code" != "000" ]; then
            log_msg "API 返回错误状态码 (HTTP ${http_code})${body_text:+: $body_text}"
        else
            log_msg "API 调用失败${err_text:+: $err_text}"
        fi

        if [ "$retry" -lt "$max_retries" ]; then
            log_msg "API 调用失败，15 秒后重试..."
            sleep 15
        fi
    done

    log_msg "API 调用最终失败，已重试 ${max_retries} 次"
    notify_failure_once "change_error" "更换 IP 接口调用失败，已重试 ${max_retries} 次"
    return 1
}

wait_for_new_ip() {
    local old_ip="$1"
    local initial_delay="$2"
    local poll_interval="$3"
    local max_wait="$4"

    local start_ts
    start_ts=$(date +%s)
    local attempt=0
    local max_attempts=$(( (max_wait - initial_delay) / poll_interval + 1 ))
    [ "$max_attempts" -lt 1 ] && max_attempts=1
    local last_seen_ip=""

    if [ "$initial_delay" -gt 0 ]; then
        sleep "$initial_delay"
    fi

    while [ "$attempt" -lt "$max_attempts" ]; do
        attempt=$((attempt + 1))
        local probe_ip=""
        probe_ip=$(fetch_public_ip "$IPv" "true" || true)
        local elapsed=$(( $(date +%s) - start_ts ))
        if [ -n "$probe_ip" ]; then
            last_seen_ip="$probe_ip"
            if [ "$probe_ip" != "$old_ip" ]; then
                printf '%s' "$probe_ip"
                return 0
            fi
            log_msg "网络连通但仍为原 IP (${probe_ip})，继续等待新 IP 生效... (${elapsed}/${max_wait}秒)" >&2
        else
            log_msg "等待网络恢复中... (${elapsed}/${max_wait}秒)" >&2
        fi

        if [ "$elapsed" -ge "$max_wait" ] || [ "$attempt" -ge "$max_attempts" ]; then
            break
        fi
        sleep "$poll_interval"
    done

    printf '%s' "$last_seen_ip"
    return 1
}

main() {
    (
        umask 077
        mkdir -p "$WORK_DIR"
    )

    if ! acquire_process_lock; then
        exit 0
    fi

    if [ -n "${LOG_FILE:-}" ]; then
        rotate_log_in_place "$LOG_FILE" 2000 1000
    fi
    rotate_log_in_place "$APP_LOG" 2000 1000

    PREV_STATUS=$(get_last_status)

    if ! CURRENT_IP=$(fetch_public_ip "$IPv" "false") || [ -z "$CURRENT_IP" ]; then
        log_msg "错误: 无法获取当前公网 IPv${IPv} 地址"
        notify_failure_once "ip_error" "无法获取当前公网 IPv${IPv} 地址"
        exit 1
    fi

    local check_res nf_state nf_code
    check_res=$(check_nf_unlock)
    nf_state="${check_res%%:*}"
    nf_code="${check_res#*:}"

    if [ "$nf_state" = "unlocked" ]; then
        log_msg "当前 IP 解锁 Netflix 非自制剧 (IP: ${CURRENT_IP}, HTTP: ${nf_code})"
        if [ "${NF_INSTALL_TEST:-0}" = "1" ]; then
            send_telegram_message "Netflix 检测安装验证完成：当前 IP 解锁正常 ✨" "true"
            set_last_status "unlocked"
        elif [ "$CHECK_ONLY" != "true" ] && [ "$PREV_STATUS" != "unlocked" ]; then
            send_telegram_message "Netflix 非自制剧解锁正常 ✨" "true"
            set_last_status "unlocked"
        fi
        exit 0
    fi

    if [ "$nf_state" = "error" ]; then
        log_msg "检测 Netflix 时网络或服务异常 (IP: ${CURRENT_IP}, HTTP: ${nf_code})，暂不更换 IP"
        notify_failure_once "net_error" "检测 Netflix 时网络或服务异常 (HTTP ${nf_code})，已跳过换 IP"
        exit 1
    fi

    # nf_state == "blocked" (HTTP 404 or 403)
    log_msg "当前 IP 不解锁 Netflix 非自制剧 (IP: ${CURRENT_IP}, HTTP: ${nf_code})"

    if [ "$CHECK_ONLY" = "true" ]; then
        log_msg "只读检测模式，不触发换 IP（将由定时任务在后台执行）"
        if [ "${NF_INSTALL_TEST:-0}" = "1" ]; then
            send_telegram_message "Netflix 检测安装验证完成：当前 IP 暂不解锁 (HTTP ${nf_code})，将由定时任务在后台自动换 IP" "false"
            set_last_status "blocked"
        fi
        exit 0
    fi

    if [ "$COOLDOWN_MINUTES" -gt 0 ]; then
        local cooldown_seconds=$((COOLDOWN_MINUTES * 60))
        local now_ts last_change_ts=0
        now_ts=$(date +%s)

        if [ -f "$LAST_CHANGE_FILE" ]; then
            local raw_ts=""
            raw_ts=$(tr -d '[:space:]' < "$LAST_CHANGE_FILE" 2>/dev/null || true)
            if [[ "$raw_ts" =~ ^[0-9]+$ ]]; then
                last_change_ts="$raw_ts"
            fi
        fi

        local time_diff=$((now_ts - last_change_ts))
        if [ "$last_change_ts" -gt 0 ] && [ "$time_diff" -ge 0 ] && [ "$time_diff" -lt "$cooldown_seconds" ]; then
            local remaining_min=$(( (cooldown_seconds - time_diff) / 60 ))
            local remaining_sec=$(( (cooldown_seconds - time_diff) % 60 ))
            log_msg "更换 IP 冷却中，还需等待 ${remaining_min}分${remaining_sec}秒"
            if [ "$PREV_STATUS" != "cooldown" ]; then
                send_telegram_message "检测到 Netflix 非自制剧不可用 (HTTP ${nf_code})，当前处于冷却期（还需 ${remaining_min}分${remaining_sec}秒）" "false"
                set_last_status "cooldown"
            fi
            exit 0
        fi
    fi

    log_msg "开始尝试更换 IP..."

    if ! trigger_ip_change; then
        exit 1
    fi
    set_last_status "blocked"

    if [ "$COOLDOWN_MINUTES" -gt 0 ]; then
        (
            umask 077
            printf '%s\n' "$(date +%s)" > "${LAST_CHANGE_FILE}.tmp.$$"
            mv -f "${LAST_CHANGE_FILE}.tmp.$$" "$LAST_CHANGE_FILE"
        )
        log_msg "已记录 IP 更换时间戳"
    fi

    local old_ip="$CURRENT_IP"
    local initial_delay=15 poll_interval=10 max_wait=95
    if [ "$CHANGE_METHOD" = "script" ]; then
        initial_delay=5
        poll_interval=5
        max_wait=180
    fi

    local new_ip=""
    if new_ip=$(wait_for_new_ip "$old_ip" "$initial_delay" "$poll_interval" "$max_wait"); then
        CURRENT_IP="$new_ip"
        log_msg "IP 更换成功: ${old_ip} -> ${new_ip}"
        send_telegram_message "检测到 Netflix 非自制剧不可用，已成功更换 IP
原IP: ${old_ip}
新IP: ${new_ip}" "true"

        trigger_ddns_sync

        log_msg "等待 10 秒后复测 Netflix..."
        sleep 10
        local recheck new_state new_code
        recheck=$(check_nf_unlock)
        new_state="${recheck%%:*}"
        new_code="${recheck#*:}"

        if [ "$new_state" = "unlocked" ]; then
            log_msg "新 IP 解锁 Netflix 非自制剧成功 (IP: ${new_ip}, HTTP: ${new_code})"
            set_last_status "unlocked"
            send_telegram_message "新 IP 解锁 Netflix 非自制剧成功！✨" "true"
        elif [ "$new_state" = "blocked" ]; then
            log_msg "新 IP 仍不解锁 Netflix 非自制剧 (IP: ${new_ip}, HTTP: ${new_code})"
            set_last_status "blocked"
            send_telegram_message "新 IP 仍不解锁 Netflix 非自制剧 (HTTP ${new_code})，请等待下次检测或手动处理" "false"
        else
            log_msg "新 IP 复测 Netflix 时网络异常 (IP: ${new_ip}, HTTP: ${new_code})"
            set_last_status "net_error"
            send_telegram_message "新 IP 已切换，但复测 Netflix 时网络异常 (HTTP ${new_code})" "false"
            exit 1
        fi
    else
        if [ -n "$new_ip" ]; then
            log_msg "等待超时，IP 未发生变化 (当前仍为: ${new_ip})"
            send_telegram_message "IP 更换命令已执行，但在等待期内 IP 未发生变化 (${new_ip})" "false"
        else
            log_msg "等待网络恢复超时，无法获取新 IP 地址"
            set_last_status "ip_error"
            send_telegram_message "IP 更换完成但无法获取新 IP 地址，网络可能仍有问题" "false"
            exit 1
        fi
    fi
}

main
BODY
        } > "${exec_script}.tmp.$$"
        chmod 700 "${exec_script}.tmp.$$"
        mv -f "${exec_script}.tmp.$$" "$exec_script"
    )

    printf '%s' "$exec_script"
}

save_meta() {
    local exec_script="$1"
    local change_method="$2"
    local change_target="$3"
    local vm_name="$4"
    local ipv="$5"
    local cooldown_minutes="$6"
    local interval="$7"
    local log_file="$8"
    local tg_enabled="$9"

    (
        umask 077
        mkdir -p "$WORK_DIR"
        {
            printf 'META_EXEC_SCRIPT=%q\n' "$exec_script"
            printf 'META_CHANGE_METHOD=%q\n' "$change_method"
            printf 'META_CHANGE_TARGET=%q\n' "$change_target"
            printf 'META_VM_NAME=%q\n' "$vm_name"
            printf 'META_IPV=%q\n' "$ipv"
            printf 'META_COOLDOWN_MINUTES=%q\n' "$cooldown_minutes"
            printf 'META_INTERVAL=%q\n' "$interval"
            printf 'META_LOG_FILE=%q\n' "$log_file"
            printf 'META_TG_ENABLED=%q\n' "$tg_enabled"
        } > "${META_FILE}.tmp.$$"
        mv -f "${META_FILE}.tmp.$$" "$META_FILE"
    )
}

mask_url_secrets() {
    local url="$1"
    local masked
    masked=$(printf '%s' "${url%%\?*}" | sed 's|\(://\)[^/@]*@|\1***@|')
    [[ "$url" == *\?* ]] && masked="${masked}?***"
    printf '%s' "$masked"
}

resolve_exec_script() {
    local filter_dir="${1:-}"
    if [ -n "$filter_dir" ]; then
        printf '%s/%s-exec.sh' "${filter_dir%/}" "$SCRIPT_NAME"
        return 0
    fi
    if [ -f "$META_FILE" ]; then
        local META_EXEC_SCRIPT=""
        # shellcheck disable=SC1090
        source "$META_FILE"
        if [ -n "$META_EXEC_SCRIPT" ]; then
            printf '%s' "$META_EXEC_SCRIPT"
            return 0
        fi
    fi
    printf '%s' "$LEGACY_EXEC_SCRIPT"
}

install_nf_check() {
    local change_ip_url="" change_script="" vm_name="" interval="30" cooldown_minutes="0"
    local install_dir="$HOME/.local/bin" bot_token="" chat_id="" ipv="4"

    OPTIND=1
    while getopts ":u:s:v:i:w:d:b:c:46" opts; do
        case "${opts}" in
            u) change_ip_url="${OPTARG}" ;;
            s) change_script="${OPTARG}" ;;
            v) vm_name="${OPTARG}" ;;
            i) interval="${OPTARG}" ;;
            w) cooldown_minutes="${OPTARG}" ;;
            d) install_dir="${OPTARG}" ;;
            b) bot_token="${OPTARG}" ;;
            c) chat_id="${OPTARG}" ;;
            4) ipv="4" ;;
            6) ipv="6" ;;
            :)
                echo "错误: 选项 -${OPTARG} 需要参数" >&2
                exit 1
                ;;
            \?)
                echo "错误: 未知选项 -${OPTARG}" >&2
                show_usage
                ;;
        esac
    done

    local missing_params=()
    local change_method="" change_target=""

    if [ -n "$change_ip_url" ] && [ -n "$change_script" ]; then
        echo "错误: 不能同时指定 API 接口 URL (-u) 和脚本路径 (-s)" >&2
        exit 1
    elif [ -n "$change_ip_url" ]; then
        if ! [[ "$change_ip_url" =~ ^https?:// ]]; then
            echo "错误: API 接口 URL (-u) 必须以 http:// 或 https:// 开头: $change_ip_url" >&2
            exit 1
        fi
        change_method="url"
        change_target="$change_ip_url"
    elif [ -n "$change_script" ]; then
        if [ ! -f "$change_script" ]; then
            echo "错误: 指定的更换 IP 脚本不存在: $change_script" >&2
            exit 1
        fi
        local script_dir script_base
        script_dir=$(cd "$(dirname "$change_script")" && pwd)
        script_base=$(basename "$change_script")
        change_script="${script_dir}/${script_base}"
        if [ ! -x "$change_script" ]; then
            echo "警告: 脚本没有执行权限，正在添加执行权限..."
            chmod +x "$change_script" || {
                echo "错误: 无法为脚本添加执行权限: $change_script" >&2
                exit 1
            }
        fi
        change_method="script"
        change_target="$change_script"
    else
        missing_params+=("更换 IP 方式: 必须指定 API 接口 URL (-u) 或脚本路径 (-s)")
    fi

    [ -z "$vm_name" ] && missing_params+=("VM 标识名称 (-v)")

    if [ "${#missing_params[@]}" -gt 0 ]; then
        echo "错误: 缺少必需参数:" >&2
        printf '  %s\n' "${missing_params[@]}" >&2
        exit 1
    fi

    if ! [[ "$interval" =~ ^[0-9]+$ ]]; then
        echo "错误: 间隔时间 (-i) 需为 1-59 分钟，或 60 的整数倍（最大 1440），当前值: $interval" >&2
        exit 1
    fi
    interval=$((10#$interval))
    if [ "$interval" -lt 1 ] || [ "$interval" -gt 1440 ] ||
        { [ "$interval" -gt 59 ] && [ $((interval % 60)) -ne 0 ]; }; then
        echo "错误: 间隔时间 (-i) 需为 1-59 分钟，或 60 的整数倍（最大 1440），当前值: $interval" >&2
        exit 1
    fi

    if ! [[ "$cooldown_minutes" =~ ^[0-9]+$ ]]; then
        echo "错误: 冷却时间 (-w) 必须为 0-1440 之间的整数（分钟），当前值: $cooldown_minutes" >&2
        exit 1
    fi
    cooldown_minutes=$((10#$cooldown_minutes))
    if [ "$cooldown_minutes" -lt 0 ] || [ "$cooldown_minutes" -gt 1440 ]; then
        echo "错误: 冷却时间 (-w) 必须为 0-1440 之间的整数（分钟），当前值: $cooldown_minutes" >&2
        exit 1
    fi

    if [ -n "$bot_token" ] && [ -z "$chat_id" ]; then
        echo "错误: 设置了 Bot Token 但缺少 Chat ID (-c)" >&2
        exit 1
    elif [ -z "$bot_token" ] && [ -n "$chat_id" ]; then
        echo "错误: 设置了 Chat ID 但缺少 Bot Token (-b)" >&2
        exit 1
    fi

    if ! command -v curl >/dev/null 2>&1; then
        echo "错误: 未找到 curl 命令，请先安装 curl" >&2
        exit 1
    fi

    mkdir -p "$install_dir"
    install_dir=$(cd "$install_dir" && pwd)

    local log_file
    log_file=$(select_log_file)

    local exec_script="$install_dir/${SCRIPT_NAME}-exec.sh"
    local candidate_script="$install_dir/.${SCRIPT_NAME}-exec.candidate.$$"

    echo "正在生成候选检测脚本并执行只读连通性验证..."
    create_execution_script "$install_dir" "$change_method" "$change_target" "$vm_name" "$ipv" "$cooldown_minutes" "$bot_token" "$chat_id" "$log_file" "$candidate_script" >/dev/null

    if ! NF_INSTALL_TEST=1 "$candidate_script" -n; then
        rm -f "$candidate_script"
        echo "验证失败，已中止安装（未修改现有脚本与定时任务），请检查公网 IPv${ipv} 出口及网络连通性" >&2
        exit 1
    fi
    echo "验证通过！"

    if [ -f "$META_FILE" ]; then
        local META_EXEC_SCRIPT=""
        # shellcheck disable=SC1090
        source "$META_FILE"
        if [ -n "$META_EXEC_SCRIPT" ] && [ "$META_EXEC_SCRIPT" != "$exec_script" ]; then
            remove_cron_matching "$META_EXEC_SCRIPT" >/dev/null 2>&1 || true
            rm -f "$META_EXEC_SCRIPT"
        fi
    elif [ -f "$LEGACY_EXEC_SCRIPT" ] && [ "$LEGACY_EXEC_SCRIPT" != "$exec_script" ]; then
        remove_cron_matching "$LEGACY_EXEC_SCRIPT" >/dev/null 2>&1 || true
        rm -f "$LEGACY_EXEC_SCRIPT"
    fi

    mv -f "$candidate_script" "$exec_script"

    local tg_enabled="false"
    [ -n "$bot_token" ] && [ -n "$chat_id" ] && tg_enabled="true"
    save_meta "$exec_script" "$change_method" "$change_target" "$vm_name" "$ipv" "$cooldown_minutes" "$interval" "$log_file" "$tg_enabled"

    if ! setup_scheduler "$exec_script" "$interval" "$SCRIPT_NAME" "$log_file"; then
        echo "定时任务自动配置未完成，但执行脚本已安装，可手动测试: $0 run"
    fi

    echo ""
    echo "安装完成！"
    echo "执行脚本: $exec_script"
    echo "定时任务: 每 $interval 分钟执行一次"
    if [ "$cooldown_minutes" -gt 0 ]; then
        echo "冷却时间: $cooldown_minutes 分钟"
    else
        echo "冷却时间: 未启用"
    fi
    echo "服务器标识: $vm_name"
    echo "IP 版本: IPv$ipv"
    if [ "$change_method" = "script" ]; then
        echo "更换 IP 方式: 执行脚本 ($change_target)"
    else
        echo "更换 IP 方式: API 接口 ($(mask_url_secrets "$change_target"))"
    fi
    if [ "$tg_enabled" = "true" ]; then
        echo "Telegram 通知: 已启用"
    else
        echo "Telegram 通知: 未启用"
    fi
}

run_nf_check() {
    local filter_dir="" check_only="false"
    OPTIND=1
    while getopts ":nd:" opts; do
        case "${opts}" in
            n) check_only="true" ;;
            d)
                if [ -d "${OPTARG}" ]; then
                    filter_dir=$(cd "${OPTARG}" && pwd)
                else
                    filter_dir="${OPTARG%/}"
                fi
                ;;
            :)
                echo "错误: 选项 -${OPTARG} 需要参数" >&2
                exit 1
                ;;
            \?)
                echo "错误: 未知选项 -${OPTARG}" >&2
                show_usage
                ;;
        esac
    done

    local exec_script
    exec_script=$(resolve_exec_script "$filter_dir")

    if [ ! -f "$exec_script" ]; then
        echo "错误: 执行脚本不存在，请先运行 install 命令" >&2
        exit 1
    fi
    if [ ! -x "$exec_script" ]; then
        echo "错误: 执行脚本没有执行权限: $exec_script" >&2
        exit 1
    fi

    echo "正在执行 Netflix 检测..."
    if [ "$check_only" = "true" ]; then
        "$exec_script" -n
    else
        "$exec_script"
    fi
}

remove_nf_check() {
    local filter_dir=""
    OPTIND=1
    while getopts ":d:" opts; do
        case "${opts}" in
            d)
                if [ -d "${OPTARG}" ]; then
                    filter_dir=$(cd "${OPTARG}" && pwd)
                else
                    filter_dir="${OPTARG%/}"
                fi
                ;;
            :)
                echo "错误: 选项 -${OPTARG} 需要参数" >&2
                exit 1
                ;;
            \?)
                echo "错误: 未知选项 -${OPTARG}" >&2
                show_usage
                ;;
        esac
    done

    echo "正在移除 Netflix 检测服务..."
    local removed_any=false
    local exec_script
    exec_script=$(resolve_exec_script "$filter_dir")

    if remove_systemd_timer "$SCRIPT_NAME"; then
        removed_any=true
    fi

    local removed_cron=false
    remove_cron_matching "# [${SCRIPT_NAME}]" && removed_cron=true || true
    remove_cron_matching "$exec_script" && removed_cron=true || true
    if [ "$exec_script" != "$LEGACY_EXEC_SCRIPT" ]; then
        remove_cron_matching "$LEGACY_EXEC_SCRIPT" && removed_cron=true || true
    fi
    if [ "$removed_cron" = "true" ]; then
        echo "已移除 cron 定时任务"
        removed_any=true
    fi

    if [ -f "$exec_script" ]; then
        rm -f "$exec_script"
        echo "已删除执行脚本: $exec_script"
        removed_any=true
    fi
    if [ "$exec_script" != "$LEGACY_EXEC_SCRIPT" ] && [ -f "$LEGACY_EXEC_SCRIPT" ]; then
        rm -f "$LEGACY_EXEC_SCRIPT"
        echo "已删除旧版执行脚本: $LEGACY_EXEC_SCRIPT"
        removed_any=true
    fi

    if [ -f "$META_FILE" ] || [ -f "$WORK_DIR/.last_ip_change" ] || [ -f "$WORK_DIR/.last_status" ]; then
        rm -f "$META_FILE" "$WORK_DIR/.last_ip_change" "$WORK_DIR/.last_status" "$WORK_DIR/.nf_check.lock"
        rm -rf "$WORK_DIR/.nf_check.lockdir"
        removed_any=true
    fi

    if [ "$removed_any" = "true" ]; then
        echo "Netflix 检测服务移除完成"
    else
        echo "未找到已安装的 Netflix 检测服务"
    fi
}

show_status() {
    local filter_dir=""
    OPTIND=1
    while getopts ":d:" opts; do
        case "${opts}" in
            d)
                if [ -d "${OPTARG}" ]; then
                    filter_dir=$(cd "${OPTARG}" && pwd)
                else
                    filter_dir="${OPTARG%/}"
                fi
                ;;
            :)
                echo "错误: 选项 -${OPTARG} 需要参数" >&2
                exit 1
                ;;
            \?)
                echo "错误: 未知选项 -${OPTARG}" >&2
                show_usage
                ;;
        esac
    done

    echo "Netflix 检测服务状态 (v${SCRIPT_VERSION})"
    echo "=================================="

    local exec_script="" vm_name="" ipv="" change_method="" change_target=""
    local cooldown_minutes="0" log_file="" tg_enabled="false"

    local use_meta=false
    if [ -f "$META_FILE" ]; then
        local META_EXEC_SCRIPT="" META_VM_NAME="" META_IPV="" META_CHANGE_METHOD=""
        local META_CHANGE_TARGET="" META_COOLDOWN_MINUTES="0" META_LOG_FILE="" META_TG_ENABLED="false"
        # shellcheck disable=SC1090
        source "$META_FILE"
        if [ -z "$filter_dir" ] || [ "$(dirname "$META_EXEC_SCRIPT")" = "$filter_dir" ]; then
            use_meta=true
            exec_script="$META_EXEC_SCRIPT"
            vm_name="$META_VM_NAME"
            ipv="$META_IPV"
            change_method="$META_CHANGE_METHOD"
            change_target="$META_CHANGE_TARGET"
            cooldown_minutes="${META_COOLDOWN_MINUTES:-0}"
            log_file="$META_LOG_FILE"
            tg_enabled="$META_TG_ENABLED"
        fi
    fi
    if [ "$use_meta" = "false" ]; then
        exec_script=$(resolve_exec_script "$filter_dir")
        if [ -f "$exec_script" ]; then
            vm_name=$(sed -n 's/^VM=//p' "$exec_script" 2>/dev/null | head -1 | tr -d "\"'" || true)
            ipv=$(sed -n 's/^IPv=//p' "$exec_script" 2>/dev/null | head -1 | tr -d "\"'" || true)
            change_method=$(sed -n -e 's/^CHANGE_METHOD=//p' -e 's/^change_method=//p' "$exec_script" 2>/dev/null | head -1 | tr -d "\"'" || true)
            change_target=$(sed -n -e 's/^CHANGE_TARGET=//p' -e 's/^change_target=//p' "$exec_script" 2>/dev/null | head -1 | tr -d "\"'" || true)
            cooldown_minutes=$(sed -n 's/^COOLDOWN_MINUTES=//p' "$exec_script" 2>/dev/null | head -1 | tr -d "\"'" || echo "0")
            local raw_tg
            raw_tg=$(sed -n 's/^TG_BOT_TOKEN=//p' "$exec_script" 2>/dev/null | head -1 | tr -d "\"'" || true)
            [ -n "$raw_tg" ] && tg_enabled="true"
        fi
    fi

    if [ -f "$exec_script" ]; then
        echo "✓ 执行脚本: $exec_script"
        [ -n "$vm_name" ] && echo "  服务器标识: $vm_name"
        [ -n "$ipv" ] && echo "  IP 版本: IPv$ipv"
        if [[ "$cooldown_minutes" =~ ^[0-9]+$ ]] && [ "$cooldown_minutes" -gt 0 ]; then
            echo "  冷却时间: ${cooldown_minutes} 分钟"
        else
            echo "  冷却时间: 未启用"
        fi
        if [ "$change_method" = "script" ]; then
            echo "  更换 IP 方式: 执行脚本 ($change_target)"
        elif [ -n "$change_method" ]; then
            echo "  更换 IP 方式: API 接口 ($(mask_url_secrets "$change_target"))"
        fi
        if [ "$tg_enabled" = "true" ]; then
            echo "  ✓ Telegram 通知: 已配置"
        else
            echo "  - Telegram 通知: 未配置"
        fi
    else
        echo "✗ 执行脚本不存在"
    fi

    local has_scheduler=false
    local marker="# [${SCRIPT_NAME}]"
    local current_cron=""
    if command -v crontab >/dev/null 2>&1; then
        current_cron=$(crontab -l 2>/dev/null || true)
    fi

    local cron_line=""
    if [ -n "$current_cron" ]; then
        cron_line=$(printf '%s\n' "$current_cron" | grep -F "$marker" | head -1 || true)
        if [ -z "$cron_line" ] && [ -n "$exec_script" ]; then
            cron_line=$(printf '%s\n' "$current_cron" | grep -F "$exec_script" | head -1 || true)
        fi
    fi

    if [ -n "$cron_line" ]; then
        echo "✓ 调度方式: cron"
        echo "  定时规则: ${cron_line%" $marker"}"
        has_scheduler=true
    fi

    if command -v systemctl >/dev/null 2>&1 && systemctl --user is-enabled "${SCRIPT_NAME}.timer" >/dev/null 2>&1; then
        local timer_status
        timer_status=$(systemctl --user is-active "${SCRIPT_NAME}.timer" 2>/dev/null || echo "inactive")
        echo "✓ 调度方式: systemd user timer (${timer_status})"
        has_scheduler=true
    fi

    if [ "$has_scheduler" = "false" ]; then
        echo "✗ 定时任务: 未发现配置"
    fi

    if [ -n "$log_file" ] && [ -f "$log_file" ]; then
        local cron_log_lines
        cron_log_lines=$(wc -l < "$log_file" 2>/dev/null | tr -d '[:space:]' || echo 0)
        echo "  Cron 日志: $log_file (${cron_log_lines} 行, 最后修改: $(get_file_mtime "$log_file"))"
    fi

    if [ -d "$WORK_DIR" ]; then
        echo "✓ 工作目录: $WORK_DIR"

        if [ -f "$WORK_DIR/.last_status" ]; then
            local last_st
            last_st=$(tr -d '[:space:]' < "$WORK_DIR/.last_status" 2>/dev/null || true)
            [ -n "$last_st" ] && echo "  上次检测状态: $last_st"
        fi

        if [[ "$cooldown_minutes" =~ ^[0-9]+$ ]] && [ "$cooldown_minutes" -gt 0 ]; then
            local last_change_file="$WORK_DIR/.last_ip_change"
            if [ -f "$last_change_file" ]; then
                local last_ts=""
                last_ts=$(tr -d '[:space:]' < "$last_change_file" 2>/dev/null || true)
                if [[ "$last_ts" =~ ^[0-9]+$ ]] && [ "$last_ts" -gt 0 ]; then
                    local now_ts time_diff cooldown_sec
                    now_ts=$(date +%s)
                    time_diff=$((now_ts - last_ts))
                    cooldown_sec=$((cooldown_minutes * 60))
                    if [ "$time_diff" -ge 0 ] && [ "$time_diff" -lt "$cooldown_sec" ]; then
                        local rem_m=$(( (cooldown_sec - time_diff) / 60 ))
                        local rem_s=$(( (cooldown_sec - time_diff) % 60 ))
                        echo "  冷却状态: 冷却中（还需 ${rem_m}分${rem_s}秒）"
                    else
                        echo "  冷却状态: 可执行更换 IP"
                    fi
                    echo "  上次更换: $(format_epoch "$last_ts")"
                else
                    echo "  冷却状态: 可执行更换 IP"
                fi
            else
                echo "  冷却状态: 可执行更换 IP（未曾触发换 IP）"
            fi
        fi

        if [ -f "$WORK_DIR/ip.txt" ]; then
            local app_lines
            app_lines=$(wc -l < "$WORK_DIR/ip.txt" 2>/dev/null | tr -d '[:space:]' || echo 0)
            echo "  运行日志: $WORK_DIR/ip.txt (${app_lines} 条)"
            if [[ "$app_lines" =~ ^[0-9]+$ ]] && [ "$app_lines" -gt 0 ]; then
                echo "  最近记录:"
                tail -n 3 "$WORK_DIR/ip.txt" | sed 's/^/    /'
            fi
        fi
    else
        echo "✗ 工作目录不存在"
    fi
}

case "${1:-}" in
    install)
        shift
        install_nf_check "$@"
        ;;
    run)
        shift
        run_nf_check "$@"
        ;;
    remove)
        shift
        remove_nf_check "$@"
        ;;
    status)
        shift
        show_status "$@"
        ;;
    *)
        show_usage
        ;;
esac
