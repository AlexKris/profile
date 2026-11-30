/*
 * po0fw.js — po0 防火墙自动加白（自用极简版）
 *
 * 对每个 token 并发发送：
 *   POST <api>/<token>/add[?slot=N]
 * 服务端按来源 /24 幂等加白，客户端宽容解析 JSON 回显并校验实际状态。
 *
 * 参数（模块 argument）：
 *   api    加白接口 base URL
 *   tokens 别名:token，逗号分隔，别名可省略
 *   slots  网络标识@槽位，逗号分隔；支持 router:网关IP（最高优先级）/ WiFi SSID / cellular / wired；未列出的网络不带 slot
 *   quiet  true 只在失败或本机新出口占坑位时通知；面板触发时成功静默、失败仍通知
 *
 * 只用到 Surge 的 $argument / $cronexp / $trigger / $input / $environment / $network / $httpClient / $persistentStore / $notification / $done。
 */

const DEFAULT_API = "https://124.221.69.228/api/firewall";
const REQ_TIMEOUT = 15;
const RETRY_DELAYS_MS = [2000, 5000]; // 初次请求 + 2 次退避重试（2s / 5s），最坏 52s < 模块 timeout=60
const CRON_FAIL_KEY = "po0fw_cron_fail";
const IPV4_RE = /^(\d{1,3}(?:\.\d{1,3}){3})(?:\/(\d{1,2}))?$/;

function safeDecode(s) {
  try { return decodeURIComponent(s); } catch (e) { return s; }
}

function stripQuotes(s) {
  const t = String(s || "").trim();
  if (t.length >= 2 && (t[0] === '"' || t[0] === "'") && t[t.length - 1] === t[0]) {
    const inner = t.slice(1, -1);
    if (inner.indexOf(t[0]) === -1) return inner.trim();
  }
  return t;
}

function parseArgs(s) {
  const o = {};
  String(s || "").split("&").forEach(kv => {
    const i = kv.indexOf("=");
    if (i > 0) o[kv.slice(0, i).trim()] = safeDecode(kv.slice(i + 1));
  });
  return o;
}

function parseTokens(raw) {
  const cleaned = stripQuotes(raw);
  if (!cleaned) return [];
  return cleaned.split(",").map(t => t.trim()).filter(Boolean).map((entry, idx) => {
    const c = entry.indexOf(":");
    const alias = (c >= 0 ? entry.slice(0, c).trim() : "") || `#${idx + 1}`;
    const tok = stripQuotes(c >= 0 ? entry.slice(c + 1) : entry);
    return { alias, tok };
  });
}

function isIOS() {
  try {
    const sys = typeof $environment !== "undefined" && $environment && $environment.system;
    return sys === "iOS" || sys === "iPadOS";
  } catch (e) {
    return false;
  }
}

// 当前网络：蜂窝 → cellular；外接/扩展坞有线（macOS 非 en0~2，iOS 非 en0）→ wired（忽略后台残留 SSID）；
// 否则有 SSID → SSID；非蜂窝且有主接口 → wired；无接口 → offline
// 注意：Surge 需要定位权限才读得到 SSID，未授权时 WiFi 也会被判成 wired（可用 router:网关IP 精确匹配）
function currentNet() {
  try {
    const v4 = ($network.v4 && $network.v4.primaryInterface) || "";
    const v6 = ($network.v6 && $network.v6.primaryInterface) || "";
    const router = ($network.v4 && $network.v4.primaryRouter) || "";
    const primary = v4 || v6;
    if (/^pdp_ip/.test(primary)) return { name: "cellular", isCell: true, offline: false, iface: primary, router };
    const ssid = $network.wifi && $network.wifi.ssid;
    const maybeBuiltinWifi = isIOS() ? primary === "en0" : /^en[012]$/.test(primary);
    if (ssid && (!primary || maybeBuiltinWifi)) {
      return { name: ssid, isCell: false, offline: false, iface: primary, router };
    }
    if (primary) return { name: "wired", isCell: false, offline: false, iface: primary, router };
    return { name: "", isCell: false, offline: true, iface: "", router: "" };
  } catch (e) {
    return { name: "", isCell: false, offline: false, iface: "", router: "" };
  }
}

function parseSlots(s) {
  const m = new Map();
  stripQuotes(s).split(",").map(t => t.trim()).filter(Boolean).forEach(t => {
    const i = t.lastIndexOf("@");
    if (i <= 0) return;
    let key = t.slice(0, i).trim();
    const rawSlot = t.slice(i + 1).trim();
    if (!key) return;
    const rm = /^router:(.+)$/i.exec(key);
    if (rm) {
      const ip = rm[1].trim();
      if (!ip) return;
      key = "router:" + ip;
    }
    if (/^\d+$/.test(rawSlot)) m.set(key, { value: String(parseInt(rawSlot, 10)), invalid: null });
    else m.set(key, { value: null, invalid: rawSlot });
  });
  return m;
}

function resolveSlot(slotMap, net) {
  if (net.router) {
    const rKey = "router:" + net.router;
    if (slotMap.has(rKey)) return { entry: slotMap.get(rKey), matchedKey: rKey, byRouter: true };
  }
  if (net.name && slotMap.has(net.name)) {
    return { entry: slotMap.get(net.name), matchedKey: net.name, byRouter: false };
  }
  return { entry: undefined, matchedKey: "", byRouter: false };
}

function toC24(ip) {
  const s = String(ip || "").trim();
  const m = IPV4_RE.exec(s);
  if (!m) return s;
  if (!m[2] || m[2] === "24" || m[2] === "32") return m[1].replace(/\.\d+$/, ".0") + "/24";
  return `${m[1]}/${m[2]}`;
}

function describeErr(err) {
  let text = "";
  if (err && typeof err === "object") text = String(err.message || err.error || err.description || "");
  else if (err !== null && err !== undefined) text = String(err);
  text = text.trim();
  return (!text || text === "null" || text === "undefined" || text === "{}") ? "网络请求失败" : text;
}

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

function postOnce(url) {
  return new Promise(resolve => {
    $httpClient.post(
      {
        url,
        policy: "DIRECT",
        timeout: REQ_TIMEOUT,
        "auto-redirect": false,
        "auto-cookie": false,
        headers: { "User-Agent": "po0fw-surge/1" },
      },
      (err, resp, body) => resolve({
        err: err ? describeErr(err) : null,
        status: resp && (resp.status || resp.statusCode),
        body: body !== null && body !== undefined ? String(body) : "",
      })
    );
  });
}

function isRetryable(r) {
  if (r.err || !r.status) return true;
  if (r.status >= 500 || r.status === 429) return true;
  if (r.status >= 400 && r.status < 500 && r.status !== 403) {
    try {
      JSON.parse(r.body);
      return false; // 规范 JSON 4xx 为确定性失败，不重试
    } catch (e) {
      return true; // 服务端偶发裸 400（如 "Error"）
    }
  }
  return false;
}

async function postWithRetry(url) {
  let r;
  for (let i = 0; i <= RETRY_DELAYS_MS.length; i++) {
    r = await postOnce(url);
    if (!isRetryable(r) || i === RETRY_DELAYS_MS.length) return r;
    await sleep(RETRY_DELAYS_MS[i]);
  }
  return r;
}

function parseResponse(r, expectedSlot) {
  if (r.err) return { ok: false, transient: true, msg: r.err, detail: "" };
  if (!r.status) return { ok: false, transient: true, msg: "网络请求失败", detail: "" };
  if (r.status === 403) {
    return {
      ok: false,
      transient: false,
      msg: "槽位冲突（HTTP 403）",
      detail: "当前出口已占用其他槽位，请先到控制台删除旧槽位",
    };
  }

  let data = null;
  try { data = JSON.parse(r.body); } catch (e) {}

  if (r.status < 200 || r.status >= 300) {
    const serverMsg = data && typeof data === "object" && (data.message || data.error);
    return {
      ok: false,
      transient: isRetryable(r),
      msg: `HTTP ${r.status}`,
      detail: String(serverMsg || r.body.trim()).slice(0, 120),
    };
  }

  if (!data || typeof data !== "object" || !Array.isArray(data.whitelist)) {
    return { ok: false, transient: false, msg: "响应异常", detail: r.body.trim().slice(0, 120) };
  }

  if (data.enabled === false) {
    return { ok: false, transient: false, msg: "防火墙未启用", detail: "请先在控制台开启该机器的防火墙白名单" };
  }

  const byIp = new Map();
  let hasSlotField = false;
  data.whitelist.forEach(item => {
    const isObj = item && typeof item === "object";
    const ip = toC24(isObj ? item.ip : item);
    if (!ip) return;
    if (isObj && Object.prototype.hasOwnProperty.call(item, "slot")) hasSlotField = true;
    const slot = isObj && item.slot !== null && item.slot !== undefined && item.slot !== "" ? String(item.slot) : null;
    if (!byIp.has(ip) || slot !== null) byIp.set(ip, { ip, slot });
  });

  const entries = [...byIp.values()];
  const limit = typeof data.limit === "number" && data.limit > 0 ? data.limit : 5;
  const currentIp = data.currentIp ? toC24(data.currentIp) : null;

  if (currentIp) {
    const matched = byIp.get(currentIp);
    if (!matched) {
      return { ok: false, transient: false, msg: "加白未生效", detail: `当前出口 ${currentIp} 不在返回白名单中` };
    }
    if (expectedSlot !== undefined && hasSlotField && matched.slot !== expectedSlot) {
      return {
        ok: false,
        transient: false,
        msg: `槽位 @${expectedSlot} 未生效`,
        detail: `当前出口 ${currentIp} 实际位于${matched.slot !== null ? `槽位 ${matched.slot}` : "浮动槽位"}`,
        entries,
        limit,
        currentIp,
      };
    }
  }

  return { ok: true, entries, limit, currentIp };
}

function readPrevNets(tok) {
  const suffix = tok.slice(-8);
  const cur = $persistentStore.read("po0fw_" + suffix);
  const raw = (cur !== null && cur !== undefined) ? cur : ($persistentStore.read("po0fw:" + suffix) || "");
  return new Set(raw ? raw.split(",").map(s => s.trim()).filter(Boolean) : []);
}

function writeNets(tok, entries) {
  const suffix = tok.slice(-8);
  $persistentStore.write(entries.map(e => e.ip).join(","), "po0fw_" + suffix);
  if ($persistentStore.read("po0fw:" + suffix) !== null) $persistentStore.write(null, "po0fw:" + suffix);
}

function formatTime() {
  const now = new Date();
  return `${String(now.getHours()).padStart(2, "0")}:${String(now.getMinutes()).padStart(2, "0")}`;
}

function formatEntries(entries, currentIp) {
  return entries.map(e => {
    const slotTag = e.slot !== null ? `@${e.slot}` : "";
    const curTag = currentIp && e.ip === currentIp ? "*" : "";
    return `${e.ip}${slotTag}${curTag}`;
  });
}

(async () => {
  try {
    const rawArg = typeof $argument !== "undefined" ? $argument : "";
    const isPanel = typeof $input !== "undefined" && !!($input && $input.purpose === "panel");
    const isAutoCron = typeof $cronexp !== "undefined" && typeof $trigger === "undefined";
    const args = parseArgs(rawArg);
    const api = (stripQuotes(args.api) || DEFAULT_API).replace(/\/+$/, "");
    const tokens = parseTokens(args.tokens);
    const quiet = stripQuotes(args.quiet).toLowerCase() !== "false";

    if (!/^https?:\/\//i.test(api)) {
      const msg = "api 地址无效";
      $notification.post("Po0 防火墙", msg, `须以 http:// 或 https:// 开头：${api}`);
      return $done({
        title: "Po0 防火墙",
        content: `❌ ${msg}`,
        icon: "exclamationmark.shield",
        "icon-color": "#FF3B30",
      });
    }

    if (!tokens.length) {
      if (!isPanel) $notification.post("Po0 防火墙", "未配置 tokens", "在模块参数里填入 pgnfw_ 开头的 token");
      return $done({
        title: "Po0 防火墙",
        content: "未配置 tokens",
        icon: "exclamationmark.shield",
        "icon-color": "#FF3B30",
      });
    }

    const net = currentNet();
    if (net.offline) {
      console.log("net=offline");
      return $done({
        title: "Po0 防火墙 · 无网络",
        content: `当前无可用网络，已跳过\n\n上次运行 ${formatTime()}`,
        icon: "wifi.slash",
        "icon-color": "#8E8E93",
      });
    }

    const { entry: slotEntry, matchedKey, byRouter } = resolveSlot(parseSlots(args.slots), net);
    if (slotEntry && slotEntry.invalid !== null) {
      const msg = `槽位无效：@${slotEntry.invalid}`;
      $notification.post("Po0 防火墙", msg, `网络 ${matchedKey} 的槽位须为非负整数（如 0～4）`);
      return $done({
        title: `Po0 防火墙 · ${matchedKey}`,
        content: `❌ ${msg}\n\n上次运行 ${formatTime()}`,
        icon: "exclamationmark.shield",
        "icon-color": "#FF3B30",
      });
    }

    const slot = slotEntry ? slotEntry.value : undefined;
    console.log(
      `net=${net.name || "unknown"} iface=${net.iface || "-"} router=${net.router || "-"} slot=${slot !== undefined ? slot : "-"}${byRouter ? " (by router)" : ""}`
    );
    const baseNetLabel = byRouter
      ? (net.name === "wired" ? "有线" : net.router)
      : (net.isCell ? "蜂窝" : net.name === "wired" ? "有线" : (net.name || "未知网络"));
    const netLabel = baseNetLabel + (slot !== undefined ? ` → 槽位 ${slot}` : "");

    const results = await Promise.all(tokens.map(async item => {
      if (!item.tok) return { item, res: { ok: false, transient: false, msg: "token 为空", detail: "请检查 tokens 参数格式" } };
      const url = `${api}/${encodeURIComponent(item.tok)}/add` + (slot !== undefined ? `?slot=${encodeURIComponent(slot)}` : "");
      const r = await postWithRetry(url);
      return { item, res: parseResponse(r, slot) };
    }));

    const lines = [];
    const failures = [];

    for (const { item, res } of results) {
      if (!res.ok) {
        failures.push({ item, res });
        lines.push(`${item.alias}  ❌ ${res.msg}`);
        if (res.entries && res.entries.length) {
          lines.push("  " + formatEntries(res.entries, res.currentIp).join(" · "));
        }
        continue;
      }

      const prevSet = readPrevNets(item.tok);
      writeNets(item.tok, res.entries);

      const isNewSlot = prevSet.size > 0 && (
        res.currentIp
          ? !prevSet.has(res.currentIp)
          : res.entries.some(e => !prevSet.has(e.ip))
      );

      const formatted = formatEntries(res.entries, res.currentIp);
      if (!isPanel) {
        if (isNewSlot) {
          $notification.post(
            `Po0 防火墙 · ${item.alias}`,
            `新占槽位 ${res.entries.length}/${res.limit} · ${netLabel}`,
            formatted.join("\n")
          );
        } else if (!quiet) {
          $notification.post(
            `Po0 防火墙 · ${item.alias}`,
            `已加白 ${res.entries.length}/${res.limit} · ${netLabel}`,
            formatted.join("\n")
          );
        }
      }

      lines.push(`${item.alias}  ✅ ${res.entries.length ? `已加白 ${res.entries.length}/${res.limit}` : "已提交"}`);
      if (formatted.length) lines.push("  " + formatted.join(" · "));
    }

    const allOk = failures.length === 0;
    if (allOk) {
      if ($persistentStore.read(CRON_FAIL_KEY) !== null) $persistentStore.write(null, CRON_FAIL_KEY);
    } else {
      const onlyTransient = failures.every(f => f.res.transient);
      let shouldNotify = true;
      if (isAutoCron && onlyTransient) {
        const failCount = (parseInt($persistentStore.read(CRON_FAIL_KEY) || "0", 10) || 0) + 1;
        $persistentStore.write(String(failCount), CRON_FAIL_KEY);
        shouldNotify = failCount >= 2;
      }
      if (shouldNotify) {
        if (failures.length === 1) {
          const { item, res } = failures[0];
          $notification.post(`Po0 防火墙 · ${item.alias}`, `加白失败 · ${res.msg}`, res.detail);
        } else {
          const body = failures.map(({ item, res }) => `${item.alias}：${res.msg}${res.detail ? `（${res.detail}）` : ""}`).join("\n");
          $notification.post("Po0 防火墙", `${failures.length}/${results.length} 台加白失败 · ${netLabel}`, body);
        }
      }
    }

    lines.push("", `上次运行 ${formatTime()}`);
    $done({
      title: `Po0 防火墙 · ${netLabel}`,
      content: lines.join("\n"),
      icon: allOk ? "checkmark.shield" : "exclamationmark.shield",
      "icon-color": allOk ? "#34C759" : "#FF3B30",
    });
  } catch (e) {
    const msg = describeErr(e);
    try { $notification.post("Po0 防火墙", "脚本异常", msg); } catch (_) {}
    $done({
      title: "Po0 防火墙",
      content: `❌ 脚本异常：${msg}`,
      icon: "exclamationmark.shield",
      "icon-color": "#FF3B30",
    });
  }
})();
