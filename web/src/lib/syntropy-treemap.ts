import type { SyntropyFileLiveness } from "@/lib/api";

export interface TreemapTile {
  file: SyntropyFileLiveness;
  x: number;
  y: number;
  w: number;
  h: number;
}

export function livenessRatio(live: number, total: number): number {
  return total > 0 ? live / total : 0;
}

export function tileToneClasses(ratio: number): string {
  if (ratio <= 0) return "bg-zinc-50 text-zinc-700 hover:bg-zinc-100";
  if (ratio < 0.15) return "bg-zinc-200 text-zinc-900 hover:bg-zinc-300/90";
  if (ratio < 0.35) return "bg-zinc-400 text-zinc-950 hover:bg-zinc-400/90";
  if (ratio < 0.6) return "bg-zinc-600 text-zinc-50 hover:bg-zinc-700";
  return "bg-zinc-900 text-zinc-50 hover:bg-zinc-800";
}

export function shortFileName(path: string): string {
  const parts = path.split("/");
  return parts[parts.length - 1] || path;
}

export function formatUnixShort(unix?: number | null): string {
  if (!unix) return "—";
  try {
    return new Date(unix * 1000).toLocaleString(undefined, {
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    });
  } catch {
    return String(unix);
  }
}

export function computeSquarifiedTreemap(files: SyntropyFileLiveness[]): TreemapTile[] {
  const positive = files
    .filter((f) => f.total_probes > 0)
    .slice()
    .sort((a, b) => b.total_probes - a.total_probes);
  if (positive.length === 0) return [];

  const totalValue = positive.reduce((s, f) => s + f.total_probes, 0);
  const items = positive.map((file) => ({
    file,
    area: (file.total_probes / totalValue) * 10_000,
  }));

  const tiles: TreemapTile[] = [];
  let x = 0;
  let y = 0;
  let w = 100;
  let h = 100;

  const worstAspect = (row: typeof items, side: number): number => {
    if (row.length === 0 || side <= 0) return Infinity;
    const sum = row.reduce((acc, it) => acc + it.area, 0);
    if (sum <= 0) return Infinity;
    let maxVal = 0;
    let minVal = Infinity;
    for (const it of row) {
      if (it.area > maxVal) maxVal = it.area;
      if (it.area < minVal) minVal = it.area;
    }
    const s2 = side * side;
    const sum2 = sum * sum;
    return Math.max((s2 * maxVal) / sum2, sum2 / (s2 * minVal));
  };

  const layoutRow = (row: typeof items) => {
    const sum = row.reduce((acc, it) => acc + it.area, 0);
    if (w >= h) {
      const stripW = h > 0 ? sum / h : 0;
      let curY = y;
      for (const it of row) {
        const tileH = stripW > 0 ? it.area / stripW : 0;
        tiles.push({ file: it.file, x, y: curY, w: stripW, h: tileH });
        curY += tileH;
      }
      x += stripW;
      w = Math.max(0, w - stripW);
    } else {
      const stripH = w > 0 ? sum / w : 0;
      let curX = x;
      for (const it of row) {
        const tileW = stripH > 0 ? it.area / stripH : 0;
        tiles.push({ file: it.file, x: curX, y, w: tileW, h: stripH });
        curX += tileW;
      }
      y += stripH;
      h = Math.max(0, h - stripH);
    }
  };

  let row: typeof items = [];
  for (const item of items) {
    const side = Math.min(w, h);
    if (row.length === 0) {
      row.push(item);
      continue;
    }
    if (worstAspect([...row, item], side) <= worstAspect(row, side)) {
      row.push(item);
    } else {
      layoutRow(row);
      row = [item];
    }
  }
  if (row.length > 0) layoutRow(row);
  return tiles;
}
