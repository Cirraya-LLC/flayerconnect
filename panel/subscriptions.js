"use strict";

function poolTime(timestamp) {
  if (!timestamp) return "尚无记录";
  const date = new Date(Number(timestamp) * 1000);
  return Number.isFinite(date.valueOf())
    ? date.toLocaleString("zh-CN", { hour12: false })
    : "超出日期范围";
}

function poolState(p) {
  if (p.retired) return ["已撤下，不再转发", "warn"];
  if (p.expired) return ["清单已过期，已暂停转发", "warn"];
  if (p.pending) return ["正在检查更新", ""];
  if (p.failures) return ["更新失败，沿用已验证的清单", "warn"];
  if (!p.sources) return ["只使用本地签名清单", ""];
  if (p.expires * 1000 - Date.now() < 86400000)
    return ["将在 24 小时内过期，请联系发布者续期", "warn"];
  return [p.succeeded ? "已验证" : "使用已验证的本地版本", "good"];
}

function hopName(n, name) {
  return name === "entry" ? (n.roaming ? "客户" : "接入") : name === "exit" ? "业务端" : name;
}

function segmentTable(n, path = 0) {
  const samples = (n.segment || []).filter((s) => !path || path === s.id);
  if (!samples.length) return "";
  return table(
    path ? "线路 " + path + " 的分段质量" : "分段质量",
    ["线路", "区段", "往返", "抖动", "探测丢失", "较基线"],
    samples.map((s) => [
      format(s.id),
      esc(hopName(n, s.from) + " → " + hopName(n, s.to)),
      s.known ? ms(s.rtt_ms) : badge("待测", "muted"),
      s.known ? ms(s.jitter_ms) : "—",
      s.known ? esc(loss(s.loss)) : "—",
      s.delta_ms == null ? "—" : (s.delta_ms > 0 ? "+" : "") + ms(s.delta_ms),
    ]),
    "",
    "medium",
  );
}

function subscriptionView(n) {
  const p = n?.pool;
  let html = "";
  if (n?.subscribed && running(n) && p) {
    const [state, color] = poolState(p);
    const sync = p.sources
      ? '<button type="button" data-command="pool-refresh" id="pool-refresh">' +
        (p.pending ? "完成后再查" : "立即检查") +
        "</button>"
      : "";
    html += box(
      p.group + "　版本 " + p.revision,
      '<div class="figure-caption">' + badge(state, color) + sync + "</div>",
    );
    html += facts("自动更新", {
      本轮检查: p.result_ready ? "已完成，等待处理结果" : null,
      到期时间: poolTime(p.expires),
      上次成功: poolTime(p.succeeded),
      最近检查: poolTime(p.checked),
      检查间隔: p.sources ? duration(p.interval) : "关闭",
      更新来源: format(p.sources) + " 个",
      连续失败: p.failures,
      候选线路: n.mesh ? n.mesh.routes + " 条，预留 " + n.mesh.slots + " 个位置" : null,
      本机服务端口: n.role === "entry" ? Object.values(n.ports).join("、") : null,
      接入方式: n.roaming ? "客户主动登记，UDP 承载" : "固定地址",
    });
    if (n.access?.length) {
      html += table(
        "客户登记",
        ["线路", "状态", "累计转发", "拒绝"],
        n.access.map((r) => [
          r.id,
          r.registered ? "已登记" : "等待客户",
          bytes(r.bytes),
          format(r.rejected),
        ]),
      );
    }
    html += segmentTable(n);
  } else if (n?.subscribed) {
    html += hint(running(n) ? "正在读取订阅…" : "启动进程后可检查订阅版本。");
  }
  if (model.sessions) {
    const saved = model.subscriptions || [];
    if (saved.length) {
      html += table(
        "已安装的客户订阅",
        ["名称", "操作"],
        saved.map((name) => {
          const label = name + "·订阅";
          const live = model.nodes.some((node) => node.name === label);
          return [
            esc(name),
            live
              ? '<button type="button" data-node="' + esc(label) + '">查看进程</button>'
              : '<button type="button" data-command="subscription-open" data-subscription="' +
                esc(name) +
                '">打开</button>',
          ];
        }),
      );
    }
    if (model.hardware.pool_https === "1")
      html += box(
        "安装客户订阅",
        '<div class="figure-caption"><span>使用发布者提供的本机 entry 目录。</span>' +
          '<button type="button" data-command="subscription-add">安装订阅…</button></div>',
      );
    else html += hint("此程序未编译 HTTPS 支持。请使用带 libcurl 的版本来安装或更新订阅。");
  }
  return html;
}

function subscriptionInstaller() {
  const modal = byId("subscription-dialog");
  const form = byId("subscription-form");
  const fields = form.elements;
  const message = byId("subscription-error");
  let pending = false;
  modal.addEventListener("close", () => {
    form.reset();
    message.textContent = "";
  });
  modal.addEventListener("cancel", (event) => {
    if (pending) event.preventDefault();
  });
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (pending || !modal.open) return;
    pending = true;
    message.textContent = "";
    for (const field of fields) field.disabled = true;
    try {
      const installed = await api("action", {
        action: "subscription-install",
        source: byId("subscription-source").value.trim(),
        name: byId("subscription-name").value,
      });
      form.reset();
      modal.close();
      report("已验证并安装 " + installed.name + "，选择打开即可启动。");
      await refresh();
      byId("view")
        .querySelector('[data-subscription="' + CSS.escape(installed.name) + '"]')
        ?.focus();
    } catch (error) {
      message.textContent =
        error instanceof TypeError ? "安装未完成，请检查本机连接。" : error.message;
    } finally {
      pending = false;
      for (const field of fields) field.disabled = false;
    }
  });
}

function kernelTables(n) {
  let html = "";
  const x = n.xdp;
  if (x) {
    html += facts("XDP 固定中继", {
      当前状态: x.active ? "已挂载" : "使用普通套接字",
      快速转发帧: format(x.packets),
      快速转发载荷: bytes(x.bytes),
      路由回退: format(x.route_miss),
      其中转发未开启: format(x.forwarding_off),
      校验回退: format(x.checksum_miss),
    });
  }
  if (!n.kernel?.active) {
    if (n.kernel_mode === "auto") html += hint("内核观测不可用，使用普通套接字统计。");
    return html;
  }
  const paths = n.paths.filter((p) => p.l3_tx != null);
  if (paths.length)
    html += table(
      "内核观测",
      ["线路", "网卡", "相邻 TCP 往返", "重传", "超时", "三层发送", "三层接收", "包头计入额度"],
      paths.map((p) => [
        p.id,
        esc(p.uplink || "自动"),
        ms(p.kernel_rtt_ms),
        p.kernel_retransmits ?? "—",
        p.kernel_timeouts ?? "—",
        bytes(p.l3_tx),
        bytes(p.l3_rx),
        p.quota_headers ? "是" : "否",
      ]),
      "",
      "compact",
    );
  const meters = n["kernel-meter"] || [];
  if (meters.length)
    html += table(
      "本进程的网卡和端口",
      ["线路", "网卡", "本地地址代号", "协议", "端口", "发送", "接收"],
      meters.map((r) => [
        r.id || "其它",
        esc(r.device),
        esc(r.local) + " / v" + r.family,
        r.proto === 6 ? "TCP" : r.proto === 17 ? "UDP" : r.proto,
        r.port || "—",
        bytes(r.tx),
        bytes(r.rx),
      ]),
      "",
      "compact",
    );
  return (
    html +
    hint(
      n.kernel.full
        ? "端口明细已满，线路总计继续。"
        : "内核数据只覆盖本进程。三层统计包含可见包头，不能直接作为服务商账单。",
    )
  );
}
