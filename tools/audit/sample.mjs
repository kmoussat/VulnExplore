// Picks test subjects from whatever data set is being served, so the audits run on real data and on the small CI fixtures.
export async function sample(base) {
  const get = async (p) => (await fetch(`${base}/data/v1/${p}`)).json();
  const { items } = await get('kev.json');
  const cve = Object.keys(items).sort()[0];
  const slugOf = (t) => t.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'unknown';
  const vendorSlug = slugOf(items[cve].vendor);
  const cweId = Object.values(items).flatMap((i) => i.cwes ?? []).find((c) => /^CWE-\d+$/.test(c)) ?? 'CWE-79';
  const second = Object.keys(items).sort()[1] ?? cve;
  const year = cve.split('-')[1];
  let vendor = '', product = '';
  try {
    const nvd = await get(`nvd/${year}.json`);
    for (const [id, rec] of Object.entries(nvd)) {
      const c = rec.cpes.find((x) => x.c.startsWith('cpe:2.3:'));
      if (c) { [, , , vendor, product] = c.c.split(':'); if (id) break; }
    }
  } catch { /* NVD data is optional */ }
  if (!product) { vendor = ''; product = items[cve].product; }
  let fresh = '';
  try {
    const { days } = await get('fresh/index.json');
    fresh = Object.keys(await get(`fresh/${days[0].date}.json`)).sort()[0] ?? '';
  } catch { /* the recent-CVE window is optional */ }
  let estimated = '';
  try {
    const { days } = await get('estimates/index.json');
    estimated = Object.keys(await get(`estimates/${days[0].date}.json`)).sort()[0] ?? '';
  } catch { /* estimates are optional */ }
  let inferred = '';
  try {
    const { days } = await get('inferred/index.json');
    const day = await get(`inferred/${days[0].date}.json`);
    inferred = Object.keys(day).sort().find((k) => day[k].cwe && day[k].affected) ?? Object.keys(day).sort()[0] ?? '';
  } catch { /* inferred data is optional */ }
  const productSlug = slugOf(items[cve].product);
  return { cve, vendor, product, productSlug, fresh, estimated, inferred, vendorSlug, cweId, second, rows: Object.keys(items).length };
}
