// SVG icons bundled at build time (supplied Aegis set + a few generic UI glyphs in the same style).
const files = import.meta.glob("../assets/icons/*.svg", { query: "?raw", import: "default", eager: true }) as Record<string, string>;
const ICONS: Record<string, string> = Object.fromEntries(
  Object.entries(files).map(([path, svg]) => [path.split("/").pop()!.replace(".svg", ""), svg]));

export type IconName = string;

export function Icon({ name, size, className = "", title }: { name: IconName; size?: number; className?: string; title?: string }) {
  const svg = ICONS[name] ?? ICONS.info;
  const style = size ? { width: size, height: size } : undefined;
  return <span className={`icon ${className}`} style={style} role={title ? "img" : undefined} aria-label={title}
    aria-hidden={title ? undefined : true} dangerouslySetInnerHTML={{ __html: svg }} />;
}
