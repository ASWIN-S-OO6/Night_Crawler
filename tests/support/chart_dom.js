/* ===========================================================================
   The chart layer's DOM, for the dashboard runtime test.

   Night Crawler's report draws four of its views with D3: the
   vulnerability heatmap, the vulnerability timeline, the network topology
   and the interactive attack-path cards. D3 builds those elements **in the
   browser**, at runtime, from JSON payloads the page ships.

   A test that only parses the HTML therefore never sees them. This file
   stands in for the D3 render step: it reads the **same payloads the
   rendered page carries** and creates the **same elements the report's D3
   code creates** — same classes, same `data-fid` / `data-fids`
   attributes, same container nesting.

   It is deliberately not a re-implementation of D3 and not a mock of the
   dashboard: it only produces the DOM the chart layer produces, so the
   dashboard's own cross-filter logic can then be driven against it.

   The contract this file implements is asserted against the renderer's
   source in `tests/dashboard_js.rs`
   (`the_chart_dom_contract_is_still_the_one_the_renderer_uses`), so a
   change to the report's D3 code fails the test loudly instead of
   silently testing a stale stand-in.

   The payloads are read from these globals, which the Rust test sets from
   the rendered HTML:

       __ncHeatmapJson   the heatmap data array
       __ncTopoJson      the topology data object
       __ncTimelineJson  the timeline data array
       __ncPathsJson     the interactive path data array

   Usage from Rust:

       __ncCharts();
   =========================================================================== */
(function (global) {
  'use strict';

  function readJson(name) {
    var raw = global[name];
    if (raw === undefined || raw === null || raw === '') return null;
    return JSON.parse(raw);
  }

  function containerOf(id) {
    return global.document.getElementById(id);
  }

  function makeSvg(container) {
    var svg = global.document.createElement('svg');
    container.appendChild(svg);
    return svg;
  }

  /* The heatmap draws one rectangle per finding, inside an SVG inside the
     container. */
  function renderHeatmap(data) {
    var container = containerOf('vuln-heatmap');
    if (!container || !data) return 0;
    var svg = makeSvg(container);
    for (var i = 0; i < data.length; i++) {
      var cell = global.document.createElement('rect');
      cell.setAttribute('class', 'heatmap-cell');
      cell.setAttribute('data-fid', data[i].fid || '');
      svg.appendChild(cell);
    }
    return data.length;
  }

  /* The timeline draws one group per event, carrying its own finding id
     and the ids of the findings it shares a chain with. */
  function renderTimeline(data) {
    var container = containerOf('vuln-timeline');
    if (!container || !data) return 0;
    var svg = makeSvg(container);
    for (var i = 0; i < data.length; i++) {
      var ev = global.document.createElement('g');
      ev.setAttribute('class', 'timeline-event');
      ev.setAttribute('data-fid', data[i].fid || '');
      ev.setAttribute('data-fids', (data[i].fids || []).join(','));
      svg.appendChild(ev);
    }
    return data.length;
  }

  /* The topology draws one group per node, carrying the findings that
     touch it. */
  function renderTopology(data) {
    var container = containerOf('network-topology');
    if (!container || !data || !data.nodes) return 0;
    var svg = makeSvg(container);
    for (var i = 0; i < data.nodes.length; i++) {
      var node = global.document.createElement('g');
      node.setAttribute('class', 'net-node');
      node.setAttribute('data-fids', (data.nodes[i].fids || []).join(','));
      svg.appendChild(node);
    }
    return data.nodes.length;
  }

  /* The interactive attack-path view draws one card per path, carrying the
     findings the chain proves. */
  function renderPaths(data) {
    var container = containerOf('attack-paths-interactive');
    if (!container || !data) return 0;
    for (var i = 0; i < data.length; i++) {
      var card = global.document.createElement('div');
      card.setAttribute('class', 'finding nc-path-card');
      card.setAttribute('data-fids', (data[i].fids || []).join(','));
      container.appendChild(card);
    }
    return data.length;
  }

  global.__ncCharts = function () {
    return {
      heatmap: renderHeatmap(readJson('__ncHeatmapJson')),
      timeline: renderTimeline(readJson('__ncTimelineJson')),
      topology: renderTopology(readJson('__ncTopoJson')),
      paths: renderPaths(readJson('__ncPathsJson'))
    };
  };
})(typeof globalThis !== 'undefined' ? globalThis : this);
