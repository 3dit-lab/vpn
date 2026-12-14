"""Read the infrastructure snapshot for display in the superadmin dashboard."""

from collections import defaultdict
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import time

SNAPSHOT = Path("/var/lib/vpn-topology/snapshot.json")
POSITIONS = {"KZ-1": (160, 155), "FI-1": (525, 66), "FI-2": (525, 155), "EE-1": (525, 244)}
LABELS = {"ok": "Доступен", "partial": "Частично доступен", "down": "Нет ответа",
          "unknown": "Нет свежих данных"}
COLORS = {"ok": "#55c99b", "partial": "#edb863", "down": "#ee7e7e", "unknown": "#8796a8"}


def overview(path=None, now=None):
    now = time.time() if now is None else now
    try:
        snapshot = json.loads((path or SNAPSHOT).read_text())
        age = now - snapshot["time"]
        if not 0 <= age <= 180:
            return None
    except (OSError, ValueError, TypeError, KeyError):
        return None

    nodes = []
    grouped = defaultdict(list)
    for node in snapshot["nodes"]:
        name = node["name"]
        if name not in POSITIONS:
            continue
        x, y = POSITIONS[name]
        nodes.append({**node, "x": x, "y": y})
        for link in node["links"]:
            if link["peer"] in POSITIONS:
                grouped[tuple(sorted((name, link["peer"])))].append({**link, "from": name})

    edges = []
    for pair, observations in grouped.items():
        by_link = defaultdict(list)
        for observation in observations:
            by_link[observation["id"]].append(observation)
        for index, (link_id, directions) in enumerate(sorted(by_link.items())):
            successes = sum(direction["reachable"] for direction in directions)
            if successes == len(directions) == 2:
                status = "ok"
            elif successes:
                status = "partial"
            else:
                status = "down" if len(directions) == 2 else "unknown"
            (x1, y1), (x2, y2) = (POSITIONS[name] for name in pair)
            offset = (index - (len(by_link) - 1) / 2) * 9
            latest = max(item["handshake"] for item in directions)
            cluster = link_id.startswith("cluster:")
            if cluster:
                curve = 680 if abs(y2 - y1) > 90 else 615
                path = f"M{x1},{y1} C{curve},{y1} {curve},{y2} {x2},{y2}"
            else:
                path = f"M{x1},{y1 + offset} L{x2},{y2 + offset}"
            edges.append({"id": link_id, "pair": pair, "status": LABELS[status], "color": COLORS[status],
                          "path": path, "cluster": cluster,
                          "directions": directions,
                          "handshake_age": max(0, int(now - latest)) if latest else None})
    stamp = datetime.fromtimestamp(snapshot["time"], timezone(timedelta(hours=4))).strftime("%d.%m.%Y %H:%M:%S")
    return {"nodes": nodes, "edges": edges, "stamp": stamp, "labels": LABELS, "colors": COLORS}


TEMPLATE = """
<section id="vpn-topology" class="card" aria-labelledby="topology-heading">
  <h2 id="topology-heading">Карта узлов VPN</h2>
  {% if topology %}
  <p><small>Обновлено {{ topology.stamp }} (Самара)</small></p>
  <div class="scroll">
  <svg viewBox="0 0 690 310" role="img" aria-labelledby="vpn-map-title" style="width:100%;min-width:540px;max-height:360px;background:#111b26;border-radius:12px">
    <title id="vpn-map-title">Текущие связи между узлами VPN</title>
    {% for edge in topology.edges %}
    <path d="{{ edge.path }}" fill="none" stroke="{{ edge.color }}" stroke-width="2"
          {% if edge.cluster %}stroke-dasharray="6 5"{% endif %}>
      <title>{{ edge.pair|join(' ↔ ') }} · {{ edge.directions[0].iface }} · {{ edge.status }}</title>
    </path>
    {% endfor %}
    {% for node in topology.nodes %}
    {% set displayed_addresses = node.addresses[:3] if node.addresses else ['Нет данных'] %}
    {% set extra = (displayed_addresses|length - 1) * 6 %}
    <g transform="translate({{ node.x }}, {{ node.y }})">
      <title>{{ node.name }} · {{ node.addresses|join(', ') if node.addresses else 'Нет данных' }}</title>
      <rect x="-65" y="{{ -25 - extra }}" width="130" height="{{ 50 + 2 * extra }}" rx="9" fill="#192b3b" stroke="{{ '#55c99b' if node.observed else '#8796a8' }}" />
      <text x="0" y="{{ -3 - extra }}" text-anchor="middle" fill="#f3f6fa" font-size="16" font-weight="700">{{ node.name }}</text>
      {% for address in displayed_addresses %}
      <text x="0" y="{{ 15 - extra + loop.index0 * 12 }}" text-anchor="middle" fill="#b9c9d9" font-size="11">{{ address }}</text>
      {% endfor %}
    </g>
    {% endfor %}
  </svg>
  </div>
  <p><small>{% for key, label in topology.labels.items() %}<span style="color:{{ topology.colors[key] }}">●</span> {{ label }}{% if not loop.last %} · {% endif %}{% endfor %} · пунктир — кластер</small></p>
  <ul>{% for node in topology.nodes %}<li><strong>{{ node.name }}</strong> · {{ node.addresses|join(', ') if node.addresses else 'Нет свежих данных об адресах' }}</li>{% endfor %}</ul>
  <details style="margin-top:12px">
    <summary style="cursor:pointer;width:fit-content;padding:8px 12px;border:1px solid #485565;border-radius:8px">
      Туннели и адреса
    </summary>
    <div class="scroll" tabindex="0" role="region" aria-label="Таблица туннелей">
    <table>
      <thead><tr><th>Узлы</th><th>Туннель и адреса</th><th>Статус</th><th>Задержка</th><th>Последний handshake</th></tr></thead>
      <tbody>{% for edge in topology.edges %}
        <tr><td>{{ edge.pair|join(' ↔ ') }}</td>
          <td>{% for link in edge.directions %}<div>{{ link["from"] }} · {{ link.iface }} · {{ link.tunnel }}{% if link.endpoint != '(none)' %} ({{ link.endpoint }}){% endif %}</div>{% endfor %}</td>
          <td><span style="color:{{ edge.color }}">●</span> {{ edge.status }}</td>
          <td>{% for link in edge.directions if link.rtt_ms is defined and link.rtt_ms is not none %}<div>{{ link["from"] }} · {{ link.rtt_ms }} мс</div>{% else %}—{% endfor %}</td>
          <td>{{ edge.handshake_age ~ ' с назад' if edge.handshake_age is not none else '—' }}</td>
        </tr>
      {% else %}<tr><td colspan="5">Связи не обнаружены</td></tr>{% endfor %}</tbody>
    </table>
    </div>
  </details>
  {% else %}
    <p>Нет свежего снимка сети.</p>
  {% endif %}
</section>
"""
