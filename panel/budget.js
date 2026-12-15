"use strict";

// Billing forms accept decimal units and IEC units. Never round an
// editable amount: re-saving a profile must keep the exact same cap.
function quotaAmount(text) {
  const value = /^([0-9]{1,16})(B|[KMGTP]i?B)?$/.exec(text);
  if (!value) return NaN;
  const suffix = value[2] || "B";
  const n = Number(value[1]) * (suffix.includes("i") ? 1024 : 1000) ** "BKMGTP".indexOf(suffix[0]);
  return Number.isSafeInteger(n) ? n : NaN;
}
function quotaSize(value, editable = false) {
  let n = Number(value);
  if (!n) return editable ? "0" : "0 B";
  if (editable) {
    for (const base of [1000, 1024]) {
      for (let i = 5; i > 0; i--) {
        const divisor = base ** i;
        if (n % divisor === 0)
          return String(n / divisor) + "BKMGTP"[i] + (base === 1024 ? "iB" : "B");
      }
    }
    return String(n);
  }
  const suffix = ["B", "KB", "MB", "GB", "TB", "PB"];
  let i = 0;
  while (n >= 1000 && i < 5) {
    i++;
    n /= 1000;
  }
  return (
    n.toLocaleString(document.documentElement.lang, { maximumFractionDigits: 2 }) + " " + suffix[i]
  );
}

function quotaOffset(minutes) {
  const abs = Math.abs(Number(minutes));
  return (
    (minutes < 0 ? "-" : "+") +
    String(Math.floor(abs / 60)).padStart(2, "0") +
    ":" +
    String(abs % 60).padStart(2, "0")
  );
}

function quotaTable(n) {
  const rows = n.quota || [];
  const writable = n.quota_edit && running(n);
  if (!writable && !rows.length) return "";
  const dirs = { tx: tr("仅发送"), rx: tr("仅接收"), both: tr("收发合计") };
  const button = (id, text) => `<button type="button" data-quota="${id}">${esc(text)}</button>`;
  const groups = rows.map((q) => {
    const ids = n.paths.filter((p) => q.paths & (1 << (p.id - 1))).map((p) => p.id);
    const title = ids.length ? tr("线路 ") + ids.join(", ") : tr("全部中继");
    const source = q.source === "interface" ? tr("整张网卡") : tr("节点转发");
    const reset = q.next_reset
      ? new Date((q.next_reset + q.offset * 60) * 1000).toISOString().slice(0, 10) +
        tr(" 重置 (UTC") +
        quotaOffset(q.offset) +
        ")"
      : tr("不重置");
    const state = q.unavailable ? tr("计量不可用") : q.blocked ? tr("已暂停") : tr("生效中");
    const percent = (100 * Number(q.used)) / Number(q.limit);
    return `<div class="quota-item">
      <div class="line"><strong>${esc(title)}</strong>${badge(state, q.blocked ? "warn" : "good")}
      <span>${source} · ${dirs[q.direction]}</span>${writable ? button(ids[0] || 0, tr("调整…")) : ""}</div>
      <progress max="100" value="${Math.min(100, percent)}" aria-label="${tr`${esc(title)}已用比例`}"></progress>
      <div>${tr`已用 ${quotaSize(q.used)} / ${quotaSize(q.limit)}　预留 ${quotaSize(q.reserve)}　可用 ${quotaSize(q.blocked ? 0 : q.remaining)}`}</div>
      <div class="note">${esc(reset)}　${format(q.used)} / ${format(q.limit)} B</div>
    </div>`;
  });
  if (writable) {
    const ids = n.paths
      .filter((p) => !rows.some((row) => row.paths & (1 << (p.id - 1))))
      .map((p) => p.id);
    if (ids.length || (!rows.length && !n.paths.length)) {
      const id = ids.includes(currentId) ? currentId : ids[0] || 0;
      groups.push(
        `<div class="line">${button(id, id ? tr`为线路 ${id} 设置流量包…` : tr("设置流量包…"))}<span class="note">${tr("可供多条线路共用")}</span></div>`,
      );
    }
  }
  return box(tr("服务器流量包"), groups.join(""));
}

function quotaEditor() {
  const modal = byId("quota-dialog");
  const editor = byId("quota-form");
  const input = editor.elements;
  let params, profile;
  function update() {
    const attach = input.attach.checked;
    hidden("quota-settings", attach);
    byId("quota-settings").disabled = attach;
    input.package.required = attach;
    input.offset.disabled = input.day.value === "0";
    put("quota-save", attach ? tr("关联") : tr("应用"));
    put(
      "quota-hint",
      tr("容量填整数，可加 GB、TB 或 GiB。重置日填 0 表示不重置。") +
        (input.interface.value
          ? tr("网卡含其他程序流量，约每秒采样，请留出余量。")
          : tr("仅计转发帧和探测，不含网络层开销。")),
    );
  }
  async function open(id) {
    if (busy || !model.current?.quota_edit || modal.open) return;
    if (dirty) return warn("请先应用或重置线路设置。");
    busy = true;
    params = { node: selected, revision: model.current.revision, id };
    try {
      const info = await api("action", { ...params, action: "quota-info" });
      profile = info.profile;
      editor.reset();
      hidden("quota-error", true);
      hidden("quota-remove", !profile);
      hidden("quota-paths-label", !id);
      hidden("quota-attach-label", Boolean(profile));
      input.package.value = info.name;
      input.package.readOnly = Boolean(profile);
      input.paths.value = info.paths;
      input.limit.value = profile ? quotaSize(profile.limit, true) : "";
      input.reserve.value = quotaSize(profile?.reserve || 0, true);
      input.day.value = profile?.day || "1";
      input.direction.value = profile?.direction || "both";
      input.offset.value = quotaOffset(profile?.offset || 0);
      input.interface.replaceChildren(new Option(tr("仅选中线路的转发流量"), ""));
      const devices = new Set(info.devices);
      if (profile?.interface) devices.add(profile.interface);
      for (const dev of devices) input.interface.add(new Option(tr("整张网卡 · ") + dev, dev));
      input.interface.value = profile?.interface || "";
      put("quota-title", (id ? tr("线路 ") + id : tr("当前节点")) + tr("的流量包"));
      put(
        "quota-overview",
        profile
          ? tr("已用 ") +
              quotaSize(profile.used) +
              " / " +
              quotaSize(profile.limit) +
              tr("。调整将影响共用这个包的本机进程。")
          : tr("仅设置当前节点。请按服务商账单选择方向和时区。"),
      );
      put(
        "quota-group",
        id
          ? tr("可选编号 ") + info.available + tr("。多个用英文逗号分隔。")
          : tr("当前节点的所有中继线路合并计量。"),
      );
      update();
      modal.showModal();
      input.limit.focus();
      input.limit.select();
    } catch (e) {
      warn(e);
    } finally {
      busy = false;
    }
  }
  async function apply(action) {
    if (busy) return;
    const data = {
      ...params,
      action,
      name: input.package.value.trim(),
      paths: input.paths.value.replaceAll(" ", ""),
      profile_revision: profile?.revision,
    };
    if (action === "quota-remove") {
      if (
        !(await ask(
          tr("解除整组限制？"),
          tr("这些线路将不再受此流量包限制。会保留本机的计数文件。"),
          tr("解除"),
        ))
      )
        return;
      data.confirm = true;
    } else if (action === "quota-save") {
      data.settings = Object.fromEntries(
        ["limit", "reserve", "used", "direction", "day", "offset", "interface"].map((key) => [
          key,
          input[key].value.trim(),
        ]),
      );
      if (data.settings.day === "0") data.settings.offset = "+00:00";
      const cap = quotaAmount(data.settings.limit),
        reserve = quotaAmount(data.settings.reserve);
      let error = "";
      if (![cap, reserve, quotaAmount(data.settings.used || "0")].every(Number.isSafeInteger))
        error = tr("请输入整数容量，可用 GB、TB 或 GiB 等单位。");
      else if (!cap || reserve >= cap) error = tr("套餐总量应大于零，预留量应小于总量。");
      if (error) {
        hidden("quota-error", false);
        put("quota-error", error);
        return;
      }
    }
    busy = true;
    byId("quota-save").disabled = true;
    try {
      const result = await api("action", data);
      modal.close();
      editKey = "";
      await refresh();
      report(
        action === "quota-remove"
          ? tr("已解除流量包，计数保留")
          : tr("流量包已应用 · ") + result.name,
      );
    } catch (e) {
      hidden("quota-error", false);
      put("quota-error", e.message);
      if (!modal.open) warn(e);
    } finally {
      busy = false;
      byId("quota-save").disabled = false;
    }
  }
  editor.addEventListener("change", update);
  editor.onsubmit = (event) => {
    event.preventDefault();
    apply(input.attach.checked ? "quota-attach" : "quota-save");
  };
  byId("quota-remove").onclick = () => apply("quota-remove");
  byId("quota-open").onclick = () => open(currentId);
  byId("view").addEventListener("click", (e) => {
    const el = e.target.closest("[data-quota]");
    if (el) open(Number(el.dataset.quota));
  });
}
