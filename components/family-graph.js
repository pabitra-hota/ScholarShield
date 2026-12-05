"use client";

export function FamilyGraph({ graph }) {
    const identifiers = graph?.identifiers || [];
    const members = graph?.members || [];
    const edges = graph?.edges || [];

    const width = 760;
    const height = Math.max(300, Math.max(identifiers.length, members.length, 1) * 62 + 80);
    const centerX = width / 2;
    const centerY = height / 2;

    const idPositions = new Map();
    const identStep = height / (identifiers.length + 1);
    identifiers.forEach((ident, idx) => {
        idPositions.set(ident.id, { x: 135, y: identStep * (idx + 1), ident });
    });

    const memberPositions = new Map();
    const memberStep = height / (members.length + 1);
    members.forEach((member, idx) => {
        memberPositions.set(member.id, { x: width - 145, y: memberStep * (idx + 1), member });
    });

    return (
        <div className="w-full overflow-x-auto rounded-2xl border border-border bg-muted/20 p-3">
            <svg
                viewBox={`0 0 ${width} ${height}`}
                className="w-full min-w-[540px] h-auto select-none"
                role="img"
                aria-label="Scam DNA identifier and reported listing connection graph"
            >
                {/* Lines from central cluster hub to identifiers and reported listings */}
                {Array.from(idPositions.values()).map(({ x, y, ident }) => (
                    <line
                        key={`hub-id-${ident.id}`}
                        x1={centerX}
                        y1={centerY}
                        x2={x + 85}
                        y2={y}
                        stroke="currentColor"
                        className="text-amber-500/45"
                        strokeWidth="1.5"
                        strokeDasharray="4 3"
                    />
                ))}
                {Array.from(memberPositions.values()).map(({ x, y, member }) => (
                    <line
                        key={`hub-mem-${member.id}`}
                        x1={centerX}
                        y1={centerY}
                        x2={x - 95}
                        y2={y}
                        stroke="currentColor"
                        className="text-primary/35"
                        strokeWidth="1.5"
                    />
                ))}

                {/* Direct edges linking each reported listing to its extracted identifier */}
                {edges.map((edge, idx) => {
                    const from = memberPositions.get(edge.fromMemberId);
                    const to = idPositions.get(edge.toIdentifierId);
                    if (!from || !to)
                        return null;
                    return (
                        <path
                            key={`edge-${idx}`}
                            d={`M ${to.x + 85} ${to.y} C ${centerX - 60} ${to.y}, ${centerX + 60} ${from.y}, ${from.x - 95} ${from.y}`}
                            fill="none"
                            stroke="currentColor"
                            className="text-rose-500/40"
                            strokeWidth="1.75"
                        />
                    );
                })}

                {/* Center Cluster Hub */}
                <g transform={`translate(${centerX}, ${centerY})`}>
                    <rect
                        x="-78"
                        y="-28"
                        width="156"
                        height="56"
                        rx="14"
                        className="fill-card stroke-primary"
                        strokeWidth="2"
                    />
                    <text textAnchor="middle" y="-4" className="fill-foreground text-[11px] font-bold">
                        Reported Cluster
                    </text>
                    <text textAnchor="middle" y="14" className="fill-muted-foreground text-[10px]">
                        {members.length} listing{members.length === 1 ? "" : "s"} linked
                    </text>
                </g>

                {/* Left Column: Masked Identifier Nodes */}
                {Array.from(idPositions.values()).map(({ x, y, ident }) => (
                    <g key={ident.id} transform={`translate(${x}, ${y})`}>
                        <rect
                            x="-115"
                            y="-21"
                            width="200"
                            height="42"
                            rx="10"
                            className="fill-card stroke-amber-500/60"
                            strokeWidth="1.5"
                        />
                        <text textAnchor="middle" x="-15" y="-3" className="fill-amber-600 dark:fill-amber-400 text-[9px] font-bold">
                            {ident.type}
                        </text>
                        <text textAnchor="middle" x="-15" y="12" className="fill-foreground text-[11px] font-mono">
                            {String(ident.value).slice(0, 24)}
                        </text>
                    </g>
                ))}

                {/* Right Column: Reported Listing Nodes */}
                {Array.from(memberPositions.values()).map(({ x, y, member }) => (
                    <g key={member.id} transform={`translate(${x}, ${y})`}>
                        <rect
                            x="-95"
                            y="-21"
                            width="210"
                            height="42"
                            rx="10"
                            className="fill-card stroke-rose-500/50"
                            strokeWidth="1.5"
                        />
                        <text textAnchor="middle" x="10" y="-3" className="fill-foreground text-[11px] font-semibold">
                            {String(member.label).slice(0, 24)}
                        </text>
                        <text textAnchor="middle" x="10" y="12" className="fill-rose-600 dark:fill-rose-400 text-[10px] font-bold">
                            Risk Score: {member.riskScore}/100
                        </text>
                    </g>
                ))}
            </svg>
        </div>
    );
}
