import React, { useEffect, useRef } from "react";
import * as d3 from "d3";

const RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, SAFE: 4 };
const COLOR = { CRITICAL: "#b3261e", HIGH: "#d1620a", MEDIUM: "#a98507", LOW: "#3b7cae", SAFE: "#2b7a58" };
const worst = (a, b) => (RANK[a] <= RANK[b] ? a : b);

export default function DependencyGraph({ findings }) {
  const ref = useRef();
  useEffect(() => {
    const svg = d3.select(ref.current);
    svg.selectAll("*").remove();
    const W = ref.current.clientWidth || 900, H = 460;
    // location -> algorithm edges; keep the 30 riskiest locations so the graph stays legible
    const locs = new Map(), algs = new Map(), links = new Map();
    for (const f of findings) {
      const l = locs.get(f.location) || { id: "L:" + f.location, label: f.location, kind: "loc", sev: "SAFE", n: 0 };
      l.sev = worst(l.sev, f.severity); l.n++; locs.set(f.location, l);
      const a = algs.get(f.algorithm) || { id: "A:" + f.algorithm, label: f.algorithm, kind: "alg", sev: f.severity, n: 0 };
      a.n++; algs.set(f.algorithm, a);
      links.set(l.id + "|" + a.id, { source: l.id, target: a.id });
    }
    const keep = new Set([...locs.values()].sort((x, y) => RANK[x.sev] - RANK[y.sev] || y.n - x.n).slice(0, 30).map((l) => l.id));
    const ls = [...links.values()].filter((e) => keep.has(e.source));
    const usedAlg = new Set(ls.map((e) => e.target));
    const nodes = [...[...locs.values()].filter((l) => keep.has(l.id)), ...[...algs.values()].filter((a) => usedAlg.has(a.id))];
    if (!nodes.length) return;
    const sim = d3.forceSimulation(nodes).force("link", d3.forceLink(ls).id((d) => d.id).distance(90))
      .force("charge", d3.forceManyBody().strength(-160)).force("center", d3.forceCenter(W / 2, H / 2))
      .force("collide", d3.forceCollide(24));
    const g = svg.append("g");
    svg.call(d3.zoom().scaleExtent([0.4, 4]).on("zoom", (e) => g.attr("transform", e.transform)));
    const link = g.append("g").attr("stroke", "#b9c2d3").selectAll("line").data(ls).join("line");
    const node = g.append("g").selectAll("g").data(nodes).join("g").style("cursor", "grab")
      .call(d3.drag().on("start", (e, d) => { if (!e.active) sim.alphaTarget(0.3).restart(); d.fx = d.x; d.fy = d.y; })
        .on("drag", (e, d) => { d.fx = e.x; d.fy = e.y; }).on("end", (e, d) => { if (!e.active) sim.alphaTarget(0); d.fx = null; d.fy = null; }));
    node.append("circle").attr("r", (d) => (d.kind === "alg" ? 11 + Math.min(10, Math.sqrt(d.n)) : 6))
      .attr("fill", (d) => (d.kind === "alg" ? COLOR[d.sev] : "#fff")).attr("stroke", (d) => COLOR[d.sev]).attr("stroke-width", 2.5);
    node.append("title").text((d) => `${d.label} (${d.n} finding${d.n > 1 ? "s" : ""})`);
    node.append("text").text((d) => (d.kind === "alg" ? d.label : d.label.split("/").pop().slice(0, 28)))
      .attr("dy", (d) => (d.kind === "alg" ? 4 : -10)).attr("text-anchor", "middle").attr("font-size", 11)
      .attr("fill", (d) => (d.kind === "alg" ? "#fff" : "#14213d")).style("pointer-events", "none");
    sim.on("tick", () => {
      link.attr("x1", (d) => d.source.x).attr("y1", (d) => d.source.y).attr("x2", (d) => d.target.x).attr("y2", (d) => d.target.y);
      node.attr("transform", (d) => `translate(${d.x},${d.y})`);
    });
    return () => sim.stop();
  }, [findings]);
  return <svg ref={ref} className="graph" role="img" aria-label="Dependency graph of cryptographic primitives across assets" />;
}
