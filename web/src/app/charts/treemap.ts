export interface TreeItem {
  id: string;
  label: string;
  value: number;
}
export interface TreeRect extends TreeItem {
  x: number;
  y: number;
  w: number;
  h: number;
}

/** Worst aspect ratio of a row of areas laid along a side of length `side`. */
function worst(row: number[], side: number): number {
  const s = row.reduce((a, b) => a + b, 0);
  const max = Math.max(...row), min = Math.min(...row);
  return Math.max((side * side * max) / (s * s), (s * s) / (side * side * min));
}

/**
 * Squarified treemap (Bruls, Huizing and van Wijk): lays items out as rectangles whose areas are proportional to their values and that
 * stay close to squares. Items with no value are dropped. The rectangles tile the box exactly. Pure.
 */
export function treemap(items: TreeItem[], width: number, height: number): TreeRect[] {
  const list = items.filter((i) => i.value > 0).sort((a, b) => b.value - a.value || a.id.localeCompare(b.id));
  const total = list.reduce((a, i) => a + i.value, 0);
  if (!list.length || width <= 0 || height <= 0) return [];
  const scale = (width * height) / total;
  const areas = list.map((i) => i.value * scale);
  const out: TreeRect[] = [];
  let x = 0, y = 0, w = width, h = height;
  let i = 0;
  while (i < list.length) {
    const side = Math.min(w, h);
    let row = [areas[i]];
    let j = i + 1;
    while (j < list.length && worst([...row, areas[j]], side) <= worst(row, side)) row.push(areas[j++]);
    const sum = row.reduce((a, b) => a + b, 0);
    if (w >= h) {
      // a column on the left, items stacked from top to bottom
      const cw = sum / h;
      let cy = y;
      row.forEach((a, k) => { const ch = a / cw; out.push({ ...list[i + k], x, y: cy, w: cw, h: ch }); cy += ch; });
      x += cw; w -= cw;
    } else {
      const rh = sum / w;
      let cx = x;
      row.forEach((a, k) => { const cwid = a / rh; out.push({ ...list[i + k], x: cx, y, w: cwid, h: rh }); cx += cwid; });
      y += rh; h -= rh;
    }
    i = j;
    row = [];
  }
  return out;
}
