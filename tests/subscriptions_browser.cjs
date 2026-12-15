// Optional Playwright checks, run via tests/subscriptions.py --browser.
const assert = require("node:assert/strict");
const { spawn, execFileSync } = require("node:child_process");
const { once } = require("node:events");
const path = require("node:path");
const readline = require("node:readline");
const { chromium } = require("playwright");

const [binary, root] = process.argv.slice(2);
const owner = path.join(root, "owner");
const widths = [2560, 1280, 1120, 1024, 840, 781, 768, 680, 430, 390, 360, 320];

async function verify(browser, installed, layered = false) {
  const args = installed
    ? ["--sessions", path.join(root, "saved")]
    : ["--bundle", path.join(layered ? path.join(root, "layered") : owner, "v1")];
  const app = spawn(binary, ["gui", "--no-open", ...args], {
    stdio: ["ignore", "pipe", "inherit"],
  });
  const page = await browser.newPage({ locale: "zh-CN", viewport: { width: 1280, height: 920 } });
  const failures = [];
  try {
    const output = readline.createInterface({ input: app.stdout });
    const first = await output[Symbol.asyncIterator]().next();
    assert(!first.done);
    const url = first.value,
      host = new URL(url).origin;
    page.on("pageerror", (e) => failures.push(e.message));
    page.on("console", (e) => {
      if (e.type() === "error") failures.push(e.text().slice(0, 100));
    });
    await page.route("**/*", (route) => {
      if (new URL(route.request().url()).origin === host) return route.continue();
      failures.push("external request");
      return route.abort();
    });
    page.setDefaultTimeout(8000);
    await page.goto(url);
    const panel = page.locator("#view");
    const see = (text) => panel.getByText(text).first().waitFor({ state: "visible" });
    const view = (key) => page.locator('#tree [data-view="' + key + '"]').click();
    await view(layered ? "graph" : "pools");
    if (layered) {
      await panel.locator('[data-member="inA"] .state').filter({ hasText: "4 / 4" }).waitFor();
      assert.equal(await panel.locator("[data-member]").count(), 8);
      assert.equal(await panel.locator(".links path").count(), 12);
      const toggle = panel.locator('[data-command="toggle-topology"]');
      await toggle.focus();
      await page.keyboard.press("Enter");
      await panel.locator('[data-route="8"]').waitFor();
      assert.equal(await panel.locator("[data-route] .connection").count(), 8);
      await page.keyboard.press("Enter");
      await panel.locator('[data-member="inB"]').waitFor();
    } else if (installed) {
      const add = page.locator('[data-command="subscription-add"]');
      const modal = page.locator("#subscription-dialog");
      const source = modal.locator("#subscription-source");
      const submit = modal.getByRole("button", { name: "验证并安装" });
      const packagePath = path.join(root, "secure", "v1", "entry");
      await page.setViewportSize({ width: 320, height: 680 });
      await add.click();
      await source.fill(packagePath);
      await page.keyboard.press("Escape");
      await add.click();
      assert.equal(await source.inputValue(), "");
      assert(await modal.evaluate((el) => el.scrollWidth <= el.clientWidth + 1));
      await source.fill(packagePath);
      await modal.locator("#subscription-name").fill("desk");
      await submit.click();
      await page.locator('[data-subscription="desk"]').waitFor();
      assert.equal(await source.inputValue(), "");
      assert(!(await panel.textContent()).includes(packagePath));
      await page.setViewportSize({ width: 1280, height: 920 });
      await page.locator('[data-subscription="lab"]').click();
      await see(/road\s+版本 1/);
      await see("客户主动登记");
      await see("更新失败，沿用已验证的清单");
      await page.locator("#pool-refresh").focus();
      await page.keyboard.press("Enter");
      await page.locator("#status").getByText("已请求检查节点池").waitFor();
    } else {
      assert.equal(await page.locator('[data-command="subscription-add"]').count(), 0);
      await see(/office\s+版本 2/);
      await see("客户 → gate");
      await see("gate → 业务端");
      execFileSync(binary, ["pool", "renew", owner]);
      await page.locator("#pool-refresh").click();
      await see(/office\s+版本 3/);
      await page.selectOption("#nodes", "node-gate");
      await see("客户登记");
      await see("已登记");
      await page.selectOption("#nodes", "entry");
      await see(/office\s+版本 3/);
    }
    await page.selectOption("#language", "en");
    if (layered) {
      await see("Live / total");
      assert.equal(await panel.locator("[data-member]").count(), 8);
    } else {
      await see(installed ? "road · Version 1" : "office · Version 3");
      if (installed) await see("Client registration over UDP");
    }
    assert.doesNotMatch(await panel.innerText(), /\p{Script=Han}/u);
    await page.selectOption("#language", "zh-CN");
    for (const width of widths) {
      await page.setViewportSize({ width, height: width < 640 ? 860 : 950 });
      await page.waitForFunction(
        () => document.documentElement.scrollWidth <= window.innerWidth + 1,
      );
      if (layered && width <= 680)
        await page.waitForFunction(() => {
          const graph = document.querySelector("#view .layered.vertical");
          return (
            graph &&
            graph.scrollWidth <= graph.clientWidth &&
            graph.scrollHeight <= graph.clientHeight
          );
        });
      const offscreen = await page.evaluate(() =>
        [...document.querySelectorAll("button")]
          .filter(
            (b) =>
              b.offsetWidth &&
              (b.getBoundingClientRect().right > innerWidth + 1 ||
                b.getBoundingClientRect().left < 0),
          )
          .map((b) => b.id),
      );
      assert.deepEqual(offscreen, [], "off-screen buttons at " + width);
      if (process.env.SNAPSHOTS && (width === 1120 || width === 390)) {
        await page.locator("#window").screenshot({
          path: path.join(
            process.env.SNAPSHOTS,
            (layered ? "layered" : installed ? "client" : "subscription") + "-" + width + ".png",
          ),
        });
      }
    }
    if (layered) {
      assert.deepEqual(failures, []);
      console.log(
        "OK grouped and per-route topology",
        widths.length,
        "widths, no external requests",
      );
      return;
    }
    await page.setViewportSize({ width: 1280, height: 920 });
    await view("diagnosis");
    await see("当前状态");
    await see("节点池");
    if (installed) {
      await see("检查失败");
      await view("pools");
      await page.locator("#power").click();
      await page.locator("#confirm").click();
      await page.locator('[data-subscription="lab"]').waitFor();
    } else {
      await see("分段测量");
      await view("graph");
      await panel.locator("svg").waitFor();
      await see("分段质量");
      assert((await panel.locator("svg").textContent()).includes("gate"));
      await view("traffic");
      await view("events");
      await see("已应用新版节点池");
    }
    assert.deepEqual(failures, []);
    console.log(
      "OK",
      installed
        ? "installed subscription and refresh"
        : "live publication, hops, registration and topology",
      widths.length,
      "widths, no external requests",
    );
  } finally {
    await page.close();
    if (app.exitCode === null) {
      const exited = once(app, "exit");
      app.kill("SIGTERM");
      await exited;
    }
  }
}
async function main() {
  const browser = await chromium.launch({ headless: true, args: ["--no-proxy-server"] });
  try {
    for (const installed of [false, true]) await verify(browser, installed);
    await verify(browser, false, true);
  } finally {
    await browser.close();
  }
}
main().catch((error) => {
  console.error(
    String(error.stack)
      .replace(/#[\w-]{40,}/g, "#…")
      .slice(0, 1200),
  );
  process.exitCode = 1;
});
