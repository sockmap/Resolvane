import assert from "node:assert/strict";
import { mkdir } from "node:fs/promises";
import { chromium } from "playwright-core";

const address = process.env.RESOLVANE_URL ?? "http://127.0.0.1:5380";
const folder = new URL("../screenshots/", import.meta.url);
await mkdir(folder, { recursive: true });
const browser = await chromium.launch({ channel: "msedge", headless: true });
try {
  for (const [name, width, height] of [["desktop", 1280, 900], ["mobile", 390, 844]]) {
    const page = await browser.newPage({ viewport: { width, height }, reducedMotion: "reduce" });
    const problems = [];
    page.on("console", (message) => message.type() === "error" && problems.push(message.text()));
    page.on("pageerror", (error) => problems.push(error.message));
    await page.goto(address);
    await page.getByRole("img", { name: /Queries blocked/ }).waitFor();
    await page.getByLabel("Domain", { exact: true }).fill("stats.doubleclick.net");
    await page.getByRole("button", { name: "Check", exact: true }).click();
    await page.getByText("Blocked by doubleclick.net").waitFor();
    await page.getByLabel("Domain", { exact: true }).fill("rule.example");
    await page.getByRole("button", { name: "Always block" }).click();
    await page.getByRole("button", { name: "Remove rule for rule.example" }).click();
    await page.getByRole("button", { name: "Remove rule for rule.example" }).waitFor({ state: "detached" });
    await page.getByRole("button", { name: /Pause blocking/ }).click();
    await page.getByRole("button", { name: /Resume blocking/ }).click();
    await page.getByRole("button", { name: /Pause blocking/ }).waitFor();
    await page.getByRole("button", { name: "Reload" }).click();
    await page.getByRole("button", { name: "Start recording" }).click();
    await page.getByText("No queries since recording started.").waitFor();
    await page.screenshot({ path: `${folder.pathname.replace(/^\/([A-Z]:)/i, "$1")}${name}.png`, fullPage: true });
    await page.getByRole("button", { name: "Stop and erase" }).click();
    await page.getByText("Recording is off.").waitFor();
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    assert.equal(overflow, 0, `${name} scrolls sideways`);
    assert.deepEqual(problems, [], `${name} console`);
    await page.close();
  }
} finally {
  await browser.close();
}
