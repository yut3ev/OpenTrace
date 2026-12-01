import { useId } from "react";
import { prefersReducedMotion } from "../utils/reference";

export interface RadarNode {
  x: number;
  y: number;
  c: string;
  t?: string;
  u?: string;
}

interface RadarSvgProps {
  id?: string;
  cx: number;
  cy: number;
  R: number;
  nodes: RadarNode[];
  label?: boolean;
  packets?: boolean;
  viewBox: string;
  style?: React.CSSProperties;
  activeNodeIndex?: number;
}

export function RadarSvg({
  id,
  cx,
  cy,
  R,
  nodes,
  label = false,
  packets = false,
  viewBox,
  style,
  activeNodeIndex = -1,
}: RadarSvgProps) {
  const uid = useId().replace(/:/g, "");
  const gradId = `sg_${uid}`;
  const rm = prefersReducedMotion();

  return (
    <svg id={id} viewBox={viewBox} style={style} aria-hidden="true">
      {!rm && (
        <defs>
          <linearGradient id={gradId} x1="0" y1="0" x2="1" y2="0">
            <stop offset="0" stopColor="var(--ac)" stopOpacity="0" />
            <stop offset="1" stopColor="var(--ac)" stopOpacity="0.28" />
          </linearGradient>
        </defs>
      )}

      {[R * 0.34, R * 0.67, R].map((r, i) => (
        <circle
          key={i}
          cx={cx}
          cy={cy}
          r={r}
          fill="none"
          stroke="#1d2530"
          strokeWidth={1.4}
          strokeDasharray={i === 2 ? "3 7" : undefined}
        />
      ))}

      <line x1={cx} y1={cy - R - 14} x2={cx} y2={cy + R + 14} stroke="#161d26" />
      <line x1={cx - R - 80} y1={cy} x2={cx + R + 80} y2={cy} stroke="#161d26" />

      {!rm && (
        <g className="sweep" style={{ transformOrigin: `${cx}px ${cy}px` }}>
          <path
            d={`M${cx},${cy} L${cx + R},${cy} A${R},${R} 0 0 0 ${cx + R * Math.cos(-0.7)},${
              cy + R * Math.sin(-0.7)
            } Z`}
            fill={`url(#${gradId})`}
          />
          <line x1={cx} y1={cy} x2={cx + R} y2={cy} stroke="var(--ac)" strokeOpacity="0.6" />
        </g>
      )}

      {nodes.map((n, i) => (
        <line
          key={`e-${i}`}
          x1={cx}
          y1={cy}
          x2={n.x}
          y2={n.y}
          stroke="#3a4552"
          strokeWidth={1.3}
        />
      ))}

      {nodes.map((n, i) => {
        const up = n.y < cy;
        const isActive = i === activeNodeIndex;
        return (
          <g key={`n-${i}`}>
            {!rm && (
              <circle
                className="pulse"
                cx={n.x}
                cy={n.y}
                r={9}
                fill={n.c}
                style={{ animationDelay: `${i * 0.5}s` }}
              />
            )}
            <circle
              cx={n.x}
              cy={n.y}
              r={20}
              fill="#0c1015"
              stroke={isActive ? "var(--ac)" : "#3a4552"}
              strokeWidth={1.5}
              className="rc"
            />
            <circle cx={n.x} cy={n.y} r={7} fill={n.c} />
            {n.t && (
              <>
                <text
                  x={n.x}
                  y={up ? n.y - 46 : n.y + 48}
                  textAnchor="middle"
                  fill="#eef2f6"
                  fontSize={15}
                  fontWeight={600}
                  fontFamily="Inter"
                >
                  {n.t}
                </text>
                <text
                  x={n.x}
                  y={up ? n.y - 28 : n.y + 66}
                  textAnchor="middle"
                  fill={n.c}
                  fontSize={12}
                  fontFamily="JetBrains Mono"
                >
                  {n.u}
                </text>
              </>
            )}
            {!rm && packets && (
              <circle r={3} fill={n.c}>
                <animateMotion
                  dur={`${2.4 + i * 0.4}s`}
                  repeatCount="indefinite"
                  path={`M${cx},${cy} L${n.x},${n.y}`}
                  begin={`${i * 0.3}s`}
                />
              </circle>
            )}
          </g>
        );
      })}

      <circle cx={cx} cy={cy} r={38} fill="#0c1015" stroke="var(--ac)" strokeWidth={2} />
      <circle
        cx={cx}
        cy={cy}
        r={26}
        fill="none"
        stroke="var(--ac)"
        strokeWidth={1.4}
        strokeDasharray="2 6"
      />
      <circle cx={cx} cy={cy} r={11} fill="var(--ac)" />

      {label && (
        <text
          x={cx}
          y={cy + 66}
          textAnchor="middle"
          fill="var(--ac)"
          fontSize={12}
          fontFamily="JetBrains Mono"
          letterSpacing=".12em"
        >
          TARGET
        </text>
      )}
    </svg>
  );
}
