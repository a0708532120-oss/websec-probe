/*
 * Scan the page after planting payloads: paste this into the Console (F12) of a page that displays the test data.
 *
 * Plant the payloads listed in the README (section "Browser check") first. They set window.__wsp.
 * Expected on a SAFE application: payloadRan = null, every count = 0, shownAsText = true.
 */
(() => {
  const count = (selector) => document.querySelectorAll(selector).length;
  const all = [...document.querySelectorAll('*')];
  const result = {
    payloadRan: window.__wsp ?? null, // anything but null means a payload DID run
    injectedImages: count('img[src="x"]'),
    foreignIframes: [...document.querySelectorAll('iframe')].filter((f) => f.srcdoc || (f.src && new URL(f.src, location.href).origin !== location.origin)).length,
    injectedScripts: [...document.querySelectorAll('script')].filter((s) => !s.src && s.textContent.includes('__wsp')).length,
    svgOnload: count('svg[onload]'),
    inlineEventHandlers: all.filter((e) => [...e.attributes].some((a) => a.name.startsWith('on'))).length,
    javascriptLinks: [...document.querySelectorAll('a[href]')].filter((a) => /^\s*javascript:/i.test(a.getAttribute('href'))).length,
    shownAsText: /<script>|<img src=x/i.test(document.body.innerText),
  };
  const bad = result.payloadRan !== null || result.injectedImages || result.foreignIframes || result.injectedScripts || result.svgOnload || result.inlineEventHandlers || result.javascriptLinks;
  console.log(bad ? '%cXSS FOUND' : '%cNo payload ran', bad ? 'color:red;font-weight:bold' : 'color:green;font-weight:bold');
  console.table(result);
  return result;
})();
