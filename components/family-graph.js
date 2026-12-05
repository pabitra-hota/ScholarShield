"use client";

import { useState } from "react";
import Link from "next/link";

/**
 * Simple zero-dependency SVG connection graph for Scam DNA members.
 * All titles, org names, and link reasons are already masked server-side.
 */
export default function FamilyGraph({ members, links }) {
    const [selectedId, setSelectedId] = useState(members[0]?.id || null);

    if (!members || members.length === 0) {
        return <p className="text-xs text-muted-foreground">No graph nodes available.</p>;
    }

    const width = 640;
    const height = 340;
    const cx = width / 2;
    const cy = height / 2;
    const radius = members.length <= 2 ? 120 : 125;

    // Position member nodes evenly around a circle
    const nodePositions = new Map();
    members.forEach((m, index) => {
        const angle = (2 * Math.PI * index) / members.length - Math.PI / 2;
        const x = members.length === 1 ? cx : cx + radius * Math.cos(angle);
        const y = members.length === 1 ? cy : cy + radius * Math.sin(angle);
        nodePositions.set(m.id, { x, y, member: m, index });
    });

    // Fallback: if stored links are empty between 2 members, connect sequentially
    const displayEdges =
        links && links.length > 0
            ? links
            : members.slice(1).map((m, idx) => ({
                  fromScanId: m.id,
                  toScanId: members[idx].id,
                  reason: m.matchReason || "Linked pattern",
              }));

    const selectedNode = nodePositions.get(selectedId)?.member || members[0];

    return (
        <div className="space-y-4">
            <div className="w-full overflow-x-auto rounded-xl border border-border bg-muted/20 p-2">
                <svg
                    viewBox={`0 0 ${width} ${height}`}
                    className="w-full max-w-[640px] h-auto mx-auto select-none"
                    role="img"
                    aria-label="Scam DNA connection graph"
                >
                    {/* Edges */}
                    {displayEdges.map((edge, idx) => {
                        const from = nodePositions.get(edge.fromScanId);
                        const to = nodePositions.get(edge.toScanId);
                        if (!from || !to) return null;
                        const midX = (from.x + to.x) / 2;
                        const midY = (from.y + to.y) / 2;
                        return (
                            <g key={`${edge.fromScanId}-${edge.toScanId}-${idx}`}>
                                <line
                                    x1={from.x}
                                    y1={from.y}
                                    x2={to.x}
                                    y2={to.y}
                                    stroke="#94a3b8"
                                    strokeWidth="2"
                                    strokeDasharray={edge.kind === "TEXT_SIMILARITY" ? "5 4" : undefined}
                                    opacity="0.7"
                                />
                                {displayEdges.length <= 6 && (
                                    <text
                                        x={midX}
                                        y={midY - 6}
                                        textAnchor="middle"
                                        fontSize="10"
                                        fill="currentColor"
                                        className="text-muted-foreground"
                                    >
                                        {(edge.reason || "").slice(0, 32)}
                                    </text>
                                )}
                            </g>
                        );
                    })}

                    {/* Nodes */}
                    {members.map((m, index) => {
                        const pos = nodePositions.get(m.id);
                        if (!pos) return null;
                        const isSelected = selectedNode?.id === m.id;
                        const fill =
                            m.riskScore >= 75
                                ? "#dc2626"
                                : m.riskScore >= 50
                                  ? "#ef4444"
                                  : "#f59e0b";
                        const label = m.domain || m.targetOrg || `Scan #${index + 1}`;
                        return (
                            <g
                                key={m.id}
                                onClick={() => setSelectedId(m.id)}
                                className="cursor-pointer"
                            >
                                <circle
                                    cx={pos.x}
                                    cy={pos.y}
                                    r={isSelected ? 24 : 20}
                                    fill={fill}
                                    stroke={isSelected ? "#2563eb" : "#ffffff"}
                                    strokeWidth={isSelected ? 4 : 2}
                                />
                                <text
                                    x={pos.x}
                                    y={pos.y + 4}
                                    textAnchor="middle"
                                    fontSize="11"
                                    fontWeight="bold"
                                    fill="#ffffff"
                                >
                                    {m.riskScore}
                                </text>
                                <text
                                    x={pos.x}
                                    y={pos.y + 38}
                                    textAnchor="middle"
                                    fontSize="11"
                                    fontWeight="600"
                                    fill="currentColor"
                                    className="text-foreground"
                                >
                                    {label.length > 22 ? `${label.slice(0, 20)}…` : label}
                                </text>
                            </g>
                        );
                    })}
                </svg>
            </div>

            {selectedNode && (
                <div className="p-3.5 rounded-xl bg-muted/40 border border-border flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
                    <div className="space-y-0.5">
                        <p className="font-bold text-foreground">{selectedNode.title}</p>
                        <p className="text-muted-foreground">
                            Risk Score: {selectedNode.riskScore}/100 •{" "}
                            {selectedNode.matchReason || "Linked pattern"}
                        </p>
                    </div>
                    <Link
                        href={`/report/${selectedNode.id}`}
                        className="shrink-0 inline-flex items-center px-3 py-1.5 rounded-lg bg-primary text-white font-semibold hover:bg-primary/90 transition-colors"
                    >
                        Open Report Summary
                    </Link>
                </div>
            )}
        </div>
    );
}

