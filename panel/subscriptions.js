"use strict";

function poolTime(timestamp) {
  if (!timestamp) return tr("尚无记录");
  const date = new Date(Number(timestamp) * 1000);
  return Number.isFinite(date.valueOf())
    ? date.toLocaleString(document.documentElement.lang, { hour12: false })
    : tr("超出日期范围");
}

function poolState(p) {
  if (p.retired) return [tr("已撤下，不再转发"), "warn"];
  if (p.expired) return [tr("清单已过期，已暂停转发"), "warn"];
  if (p.pending) return [tr("正在检查更新"), ""];
  if (p.failures) return [tr("更新失败，沿用已验证的清单"), "warn"];
  if (!p.sources) return [tr("只使用本地签名清单"), ""];
  if (p.expires * 1000 - Date.now() < 86400000)
    return [tr("将在 24 小时内过期，请联系发布者续期"), "warn"];
  return [p.succeeded ? tr("已验证") : tr("使用已验证的本地版本"), "good"];
}

function hopName(n, name) {
  return name === "entry"
    ? n.roaming
      ? tr("客户")
      : tr("接入")
    : name === "exit"
      ? tr("业务端")
      : name;
}

function layeredDiagram(n, paths) {
  const ids = paths.map((p) => p.id);
  const end = (key) => [{ name: hopName(n, key), live: n.live, paths: ids }];
  const columns = [end("entry"), ...n.layers, end("exit")];
  const largest = Math.max(...n.layers.map((layer) => layer.length));
  const vertical = small.matches && largest <= 3;
  const height = vertical ? columns.length * 64 - 8 : largest * 62 + 34;
  const width = vertical ? (largest === 3 ? 312 : 288) : 116 * columns.length - 16;
  let active = 0,
    backup = 0;
  for (const s of n.session || []) {
    active |= s.selected_mask;
    if (s.reserve_path) backup |= 1 << (s.reserve_path - 1);
  }
  const live = new Set(paths.filter((p) => p.usable).map((p) => p.id));
  const points = columns.map((layer, i) =>
    layer.map((node, j) => ({
      ...node,
      x: vertical ? 48 + ((width - 52) * (j + 0.5)) / layer.length : i * 116 + 50,
      y: vertical ? i * 64 + 28 : 22 + ((height - 22) * (j + 0.5)) / layer.length,
    })),
  );
  const edges = ["", "", "", ""];
  const labels = [];
  for (const [i, layer] of points.entries()) {
    if (i && i < points.length - 1) {
      const x = vertical ? 24 : layer[0].x;
      const y = vertical ? layer[0].y + 4 : 18;
      labels.push(`<text x="${x}" y="${y}">${tr`第 ${i} 层`}</text>`);
    }
    for (const a of layer) {
      for (const b of points[i + 1] || []) {
        const link = a.paths.filter((id) => b.paths.includes(id));
        if (!link.length) continue;
        const mask = link.reduce((m, id) => (live.has(id) ? m | (1 << (id - 1)) : m), 0);
        const rank = mask & active ? 3 : mask & backup ? 2 : mask ? 1 : 0;
        const d = vertical
          ? `M${a.x} ${a.y + 21}L${b.x} ${b.y - 21}`
          : `M${a.x + 39} ${a.y}L${b.x - 39} ${b.y}`;
        edges[rank] += `<path d="${d}"><title>${tr`线路 ${link.join(tr("、"))}`}</title></path>`;
      }
      const pathsLabel = `${a.live} / ${a.paths.length}`;
      const name = a.name.length > 9 ? a.name.slice(0, 8) + "…" : a.name;
      labels.push(`<g data-member="${esc(a.name)}" transform="translate(${a.x},${a.y})">
        <title>${esc(a.name)} · ${tr`线路 ${a.paths.join(tr("、"))} · 可用 ${pathsLabel}`}</title>
        <rect class="device" x="-39" y="-21" width="78" height="42" rx="2" />
        <text y="-3">${esc(name)}</text>
        <text y="14" class="state ${a.live ? "good" : "bad"}">${pathsLabel}</text></g>`);
    }
  }
  const types = ["unavailable", "ready", "reserve", "carrying"];
  const lines = edges.map((group, i) => `<g class="links ${types[i]}">${group}</g>`).join("");
  return box(
    tr("路径拓扑"),
    `<div class="diagram layered ${vertical ? "vertical" : columns.length > 5 ? "wide-graph" : ""}">
    <svg viewBox="0 0 ${width} ${height}" text-anchor="middle" aria-label="${tr("分层拓扑，各节点的可用线路数和经过线路数")}" role="group">
    ${lines}${labels.join("")}</svg></div>
    <div class="figure-caption">${tr("可用 / 经过")}　<span class="good">━ ${tr("在用")}</span>
    <span class="info">┄ ${tr("补发候选")}</span><span>─ ${tr("就绪")}</span><span class="bad">┄ ${tr("暂不可用")}</span>
    <button type="button" data-command="toggle-topology">${tr("逐条显示")}</button></div>`,
  );
}

function segmentTable(n, path = 0) {
  const samples = (n.segment || []).filter((s) => !path || path === s.id);
  if (!samples.length) return "";
  return table(
    path ? tr("线路 ") + path + tr(" 的分段质量") : tr("分段质量"),
    [tr("线路"), tr("区段"), tr("往返"), tr("抖动"), tr("探测丢失"), tr("较基线")],
    samples.map((s) => [
      format(s.id),
      esc(hopName(n, s.from) + " → " + hopName(n, s.to)),
      s.known ? ms(s.rtt_ms) : badge(tr("待测"), "muted"),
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
        (p.pending ? tr("完成后再查") : tr("立即检查")) +
        "</button>"
      : "";
    html += box(
      p.group + tr("　版本 ") + p.revision,
      '<div class="figure-caption">' + badge(state, color) + sync + "</div>",
    );
    html += facts(tr("自动更新"), {
      本轮检查: p.result_ready ? tr("已完成，等待处理结果") : null,
      到期时间: poolTime(p.expires),
      上次成功: poolTime(p.succeeded),
      最近检查: poolTime(p.checked),
      检查间隔: p.sources ? duration(p.interval) : tr("关闭"),
      更新来源: format(p.sources) + tr(" 个"),
      连续失败: p.failures,
      候选线路: n.mesh ? n.mesh.routes + tr(" 条，预留 ") + n.mesh.slots + tr(" 个位置") : null,
      本机服务端口: n.role === "entry" ? Object.values(n.ports).join(tr("、")) : null,
      接入方式: n.roaming ? tr("客户主动登记，UDP 承载") : tr("固定地址"),
    });
    if (n.access?.length) {
      html += table(
        tr("客户登记"),
        [tr("线路"), tr("状态"), tr("累计转发"), tr("拒绝")],
        n.access.map((r) => [
          r.id,
          r.registered ? tr("已登记") : tr("等待客户"),
          bytes(r.bytes),
          format(r.rejected),
        ]),
      );
    }
    html += segmentTable(n);
  } else if (n?.subscribed) {
    html += hint(running(n) ? tr("正在读取订阅…") : tr("启动进程后可检查订阅版本。"));
  }
  if (model.sessions) {
    const saved = model.subscriptions || [];
    if (saved.length) {
      html += table(
        tr("已安装的客户订阅"),
        [tr("名称"), tr("操作")],
        saved.map((name) => {
          const label = name + "·订阅";
          const live = model.nodes.some((node) => node.name === label);
          return [
            esc(name),
            live
              ? '<button type="button" data-node="' + esc(label) + `">${tr("查看进程")}</button>`
              : '<button type="button" data-command="subscription-open" data-subscription="' +
                esc(name) +
                `">${tr("打开")}</button>`,
          ];
        }),
      );
    }
    if (model.hardware.pool_https === "1")
      html += box(
        tr("安装客户订阅"),
        `<div class="figure-caption"><span>${tr("使用发布者提供的本机 entry 目录。")}</span>` +
          `<button type="button" data-command="subscription-add">${tr("安装订阅…")}</button></div>`,
      );
    else html += hint(tr("此程序未编译 HTTPS 支持。请使用带 libcurl 的版本来安装或更新订阅。"));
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
      report(tr("已验证并安装 ") + installed.name + tr("，选择打开即可启动。"));
      await refresh();
      byId("view")
        .querySelector('[data-subscription="' + CSS.escape(installed.name) + '"]')
        ?.focus();
    } catch (error) {
      message.textContent =
        error instanceof TypeError ? tr("安装未完成，请检查本机连接。") : error.message;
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
    html += facts(tr("XDP 固定中继"), {
      当前状态: x.active ? tr("已挂载") : tr("使用普通套接字"),
      快速转发帧: format(x.packets),
      快速转发载荷: bytes(x.bytes),
      路由回退: format(x.route_miss),
      其中转发未开启: format(x.forwarding_off),
      校验回退: format(x.checksum_miss),
    });
  }
  if (!n.kernel?.active) {
    if (n.kernel_mode === "auto") html += hint(tr("内核观测不可用，使用普通套接字统计。"));
    return html;
  }
  const paths = n.paths.filter((p) => p.l3_tx != null);
  if (paths.length)
    html += table(
      tr("内核观测"),
      [
        tr("线路"),
        tr("网卡"),
        tr("相邻 TCP 往返"),
        tr("重传"),
        tr("超时"),
        tr("三层发送"),
        tr("三层接收"),
        tr("包头计入额度"),
      ],
      paths.map((p) => [
        p.id,
        esc(p.uplink || tr("自动")),
        ms(p.kernel_rtt_ms),
        p.kernel_retransmits ?? "—",
        p.kernel_timeouts ?? "—",
        bytes(p.l3_tx),
        bytes(p.l3_rx),
        p.quota_headers ? tr("是") : tr("否"),
      ]),
      "",
      "compact",
    );
  const meters = n["kernel-meter"] || [];
  if (meters.length)
    html += table(
      tr("本进程的网卡和端口"),
      [tr("线路"), tr("网卡"), tr("本地地址代号"), tr("协议"), tr("端口"), tr("发送"), tr("接收")],
      meters.map((r) => [
        r.id || tr("其它"),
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
        ? tr("端口明细已满，线路总计继续。")
        : tr("内核数据只覆盖本进程。三层统计包含可见包头，不能直接作为服务商账单。"),
    )
  );
}
