// FILE: scripts/chrome_storage_fixture/gen.js (run twice: the reopen turns the Local Storage log into a table)
const { chromium } = require('playwright');
(async () => {
  const ctx = await chromium.launchPersistentContext(process.argv[2], {headless: true});
  const p = await ctx.newPage();
  await p.goto('http://localhost:8765/index.html');
  await p.waitForFunction(() => document.title === 'done', null, {timeout: 20000});
  await p.waitForTimeout(3000);
  await ctx.close();
})();
