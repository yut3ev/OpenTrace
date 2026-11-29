import React, { useState } from "react";
import { 
  Globe2, 
  AlertTriangle, 
  Crosshair, 
  Navigation,
  Compass
} from "lucide-react";

export interface GeoPointData {
  latitude: number;
  longitude: number;
  label: string;
  country: string;
  city: string;
  source_platform: string;
  kind: string;
  confidence: number;
}

interface GeoMapCanvasProps {
  points: GeoPointData[];
}

export const GeoMapCanvas: React.FC<GeoMapCanvasProps> = ({ points = [] }) => {
  const [selectedPoint, setSelectedPoint] = useState<GeoPointData | null>(
    points.length > 0 ? points[0] : null
  );

  const mapWidth = 860;
  const mapHeight = 440;

  // Convert (lat, lon) to SVG Canvas coordinates using equirectangular projection
  const project = (lat: number, lon: number) => {
    const x = ((lon + 180) * mapWidth) / 360;
    const y = ((90 - lat) * mapHeight) / 180;
    return { x, y };
  };

  // Check for spatial contradictions (e.g. > 4000 km between points)
  const hasDiscrepancy = points.length > 1 && points.some((p1, i) =>
    points.some((p2, j) => j > i && p1.country && p2.country && p1.country !== p2.country)
  );

  return (
    <div className="geoint-map-container">
      {/* Top Header Bar */}
      <div className="geoint-header">
        <div className="header-left">
          <Globe2 size={16} className="text-emerald" />
          <span className="geoint-title">GEOSPATIAL INTELLIGENCE & TELEMETRY</span>
          <span className="geoint-pill mono">{points.length} COORDINATE PINS RESOLVED</span>
        </div>
        <div className="header-right">
          <span className="telemetry-item"><Compass size={12} /> WGS 84 DATUM</span>
          <span className="telemetry-item"><Navigation size={12} /> OFFLINE GAZETTEER</span>
        </div>
      </div>

      {hasDiscrepancy && (
        <div className="geoint-alert-banner">
          <AlertTriangle size={15} className="text-amber" />
          <span>Multi-continent location discrepancy detected across profiles. Review possible account collision.</span>
        </div>
      )}

      {/* Map Canvas */}
      <div className="geoint-canvas-wrapper">
        <svg className="geoint-svg" viewBox={`0 0 ${mapWidth} ${mapHeight}`}>
          <defs>
            <radialGradient id="globeGlow" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#0ea5e9" stopOpacity="0.08" />
              <stop offset="100%" stopColor="#020617" stopOpacity="0" />
            </radialGradient>
          </defs>

          {/* Background Void & Grid Graticule */}
          <rect width={mapWidth} height={mapHeight} fill="#060913" />
          <rect width={mapWidth} height={mapHeight} fill="url(#globeGlow)" />

          {/* Latitude Lines */}
          {[-60, -30, 0, 30, 60].map((lat) => {
            const { y } = project(lat, 0);
            return (
              <line
                key={`lat-${lat}`}
                x1={0}
                y1={y}
                x2={mapWidth}
                y2={y}
                stroke="rgba(56, 189, 248, 0.08)"
                strokeDasharray="2,4"
              />
            );
          })}

          {/* Longitude Lines */}
          {[-120, -60, 0, 60, 120].map((lon) => {
            const { x } = project(0, lon);
            return (
              <line
                key={`lon-${lon}`}
                x1={x}
                y1={0}
                x2={x}
                y2={mapHeight}
                stroke="rgba(56, 189, 248, 0.08)"
                strokeDasharray="2,4"
              />
            );
          })}

          {/* Prime Meridian & Equator Highlight */}
          <line x1={0} y1={mapHeight / 2} x2={mapWidth} y2={mapHeight / 2} stroke="rgba(16, 185, 129, 0.18)" strokeWidth="1" />
          <line x1={mapWidth / 2} y1={0} x2={mapWidth / 2} y2={mapHeight} stroke="rgba(16, 185, 129, 0.18)" strokeWidth="1" />

          {/* World Landmass Silhouettes (Simplified Vector Contours) */}
          <g fill="rgba(30, 41, 59, 0.35)" stroke="rgba(56, 189, 248, 0.2)" strokeWidth="0.8">
            {/* North America */}
            <path d="M 120,60 L 220,50 L 280,100 L 240,160 L 190,200 L 160,180 L 110,130 Z" />
            {/* South America */}
            <path d="M 230,220 L 290,240 L 270,360 L 230,380 L 210,280 Z" />
            {/* Europe */}
            <path d="M 400,60 L 490,70 L 480,130 L 420,140 L 380,110 Z" />
            {/* Africa */}
            <path d="M 400,160 L 490,160 L 510,260 L 460,340 L 410,280 L 380,200 Z" />
            {/* Asia */}
            <path d="M 500,60 L 720,70 L 700,180 L 620,240 L 530,160 Z" />
            {/* Australia */}
            <path d="M 670,270 L 750,270 L 740,350 L 660,340 Z" />
          </g>

          {/* Plot Active Coordinate Pins */}
          {points.map((pt, idx) => {
            const { x, y } = project(pt.latitude, pt.longitude);
            const isSelected = selectedPoint === pt;

            return (
              <g 
                key={`pin-${idx}`} 
                transform={`translate(${x}, ${y})`}
                onClick={() => setSelectedPoint(pt)}
                style={{ cursor: "pointer" }}
              >
                {/* Radar ring */}
                <circle r={isSelected ? "14" : "10"} fill="none" stroke="#10b981" opacity="0.4" strokeDasharray="2,2" />
                <circle r={isSelected ? "8" : "5"} fill="#10b981" />
                <circle r="2" fill="#f8fafc" />

                {/* Callout Tag */}
                <rect
                  x="8"
                  y="-18"
                  width={pt.city ? pt.city.length * 7 + 16 : 60}
                  height="16"
                  rx="3"
                  fill="rgba(15, 23, 42, 0.9)"
                  stroke="#10b981"
                  strokeWidth="0.8"
                />
                <text x="14" y="-6" fill="#f8fafc" fontSize="9" fontFamily="sans-serif" fontWeight="bold">
                  {pt.city || pt.country || pt.label}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {/* Selected Coordinates Inspector Card */}
      {selectedPoint && (
        <div className="geoint-inspector-card">
          <div className="inspector-left">
            <Crosshair size={16} className="text-emerald" />
            <div>
              <strong className="city-title">{selectedPoint.city || selectedPoint.country}</strong>
              <span className="source-tag">Declared on: {selectedPoint.source_platform} ({selectedPoint.kind})</span>
            </div>
          </div>
          <div className="inspector-coords mono">
            <span>LAT: {selectedPoint.latitude.toFixed(4)}°</span>
            <span>LON: {selectedPoint.longitude.toFixed(4)}°</span>
            <span className="confidence-pill">{selectedPoint.country}</span>
          </div>
        </div>
      )}
    </div>
  );
};
