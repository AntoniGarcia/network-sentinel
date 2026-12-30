"""Panel de visibilidad de red sobre la telemetría del monitor."""
from collections import defaultdict
from html import escape
import ipaddress
import math
import sqlite3
import time

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from audit_ui import render_audit
from security import local_networks
from ui_theme import FONT_FAMILY, PALETTE, apply_chart_layout


@st.cache_data(ttl=30)
def available_networks():
    return local_networks()


def frame(rows):
    result = pd.DataFrame(rows)
    for col in ("Hora", "Primero", "Ultimo", "Confirmado", "Revisada"):
        if col in result:
            result[col] = pd.to_datetime(result[col], unit="s", utc=True).dt.strftime(
                "%Y-%m-%d %H:%M:%S UTC"
            )
    return result


def _is_non_unicast(ip, broadcasts, known_ips):
    try:
        addr = ipaddress.ip_address(str(ip).split("%")[0])
    except ValueError:
        return True
    if addr.is_multicast or addr.is_unspecified:
        return True
    text = str(addr)
    if text == "255.255.255.255" or text in broadcasts:
        return True
    if text not in known_ips and addr.version == 4 and addr.is_private and text.endswith(".255"):
        return True
    return False


def network_figure(rows, devices):
    kinds = {d["IP"]: d["Tipo"] for d in devices}
    names = {d["IP"]: d.get("Nombre", "") for d in devices}
    broadcasts = set()
    for dev in devices:
        subred = dev.get("Subred")
        if subred:
            try:
                net = ipaddress.ip_network(subred, strict=False)
                if net.version == 4:
                    broadcasts.add(str(net.broadcast_address))
            except ValueError:
                pass

    totals = defaultdict(int)
    edges = defaultdict(int)
    for row in rows:
        src, dst = row["Origen"], row["Destino"]
        if _is_non_unicast(src, broadcasts, kinds) or _is_non_unicast(dst, broadcasts, kinds):
            continue
        edges[(src, dst)] += row["Bytes"]
        totals[src] += row["Bytes"]
        totals[dst] += row["Bytes"]

    chosen = sorted(totals, key=totals.get, reverse=True)[:40]
    if not chosen:
        chosen = [
            d["IP"]
            for d in devices
            if d["Tipo"] != "Externo" and not _is_non_unicast(d["IP"], broadcasts, kinds)
        ][:40]

    positions = {}
    lanes = [
        (-1, "Este equipo", "Este equipo", "middle left"),
        (0, "LAN", "Red local (LAN)", "top center"),
        (1, "Externo", "Externo", "middle right"),
    ]
    max_lane_nodes = 1
    for x, kind, _, _ in lanes:
        members = sorted(
            (ip for ip in chosen if kinds.get(ip, "Externo") == kind),
            key=lambda ip: (-totals[ip], ip),
        )
        max_lane_nodes = max(max_lane_nodes, len(members))
        count = len(members)
        for i, ip in enumerate(members):
            y = 0.0 if count == 1 else 0.96 - (2 * 0.96 * i) / (count - 1)
            positions[ip] = (x, y)

    fig = go.Figure()

    for divider_x in (-0.5, 0.5):
        fig.add_shape(
            type="line",
            x0=divider_x,
            x1=divider_x,
            y0=-1.08,
            y1=1.08,
            line=dict(color="rgba(148, 163, 184, 0.14)", width=1, dash="dot"),
        )

    for x, _, title, _ in lanes:
        fig.add_annotation(
            x=x,
            y=1.16,
            text=f"<b>{title}</b>",
            showarrow=False,
            font=dict(family=FONT_FAMILY, size=11, color=PALETTE["muted"]),
        )

    if not positions:
        fig.add_annotation(
            text="Sin nodos visibles para el filtro actual. Inicia la captura o ejecuta descubrimiento LAN.",
            xref="paper",
            yref="paper",
            x=0.5,
            y=0.48,
            showarrow=False,
            font=dict(family=FONT_FAMILY, size=13, color=PALETTE["muted"]),
        )

    for (src, dst), size in sorted(edges.items(), key=lambda pair: pair[1], reverse=True)[:70]:
        if src not in positions or dst not in positions:
            continue
        x1, y1 = positions[src]
        x2, y2 = positions[dst]
        fig.add_trace(
            go.Scatter(
                x=[x1, x2],
                y=[y1, y2],
                mode="lines",
                line=dict(
                    color="rgba(96, 165, 250, 0.25)",
                    width=min(4.0, 1 + math.log10(size + 1) / 2.2),
                ),
                text=[f"<b>{escape(src)} → {escape(dst)}</b><br>{size / 1024:.1f} KiB"] * 2,
                hoverinfo="text",
                showlegend=False,
            )
        )

    colors = {
        "Este equipo": PALETTE["blue"],
        "LAN": PALETTE["emerald"],
        "Externo": PALETTE["amber"],
    }
    text_positions = {kind: pos for _, kind, _, pos in lanes}
    for kind, color in colors.items():
        ips = [ip for ip in positions if kinds.get(ip, "Externo") == kind]
        fig.add_trace(
            go.Scatter(
                x=[positions[ip][0] for ip in ips],
                y=[positions[ip][1] for ip in ips],
                mode="markers+text",
                text=[
                    f" {escape(names.get(ip) or ip)} "
                    if text_positions[kind] != "top center"
                    else escape(names.get(ip) or ip)
                    for ip in ips
                ],
                textposition=text_positions[kind],
                textfont=dict(family=FONT_FAMILY, size=11, color=PALETTE["text"]),
                name=kind,
                marker=dict(
                    size=[10 + min(10, math.log10(totals[ip] + 1) * 1.6) for ip in ips],
                    color=color,
                    line=dict(color=PALETTE["bg"], width=1.6),
                ),
                hovertext=[
                    f"<b>{escape(names.get(ip) or ip)}</b><br>"
                    f"IP: {escape(ip)}<br>"
                    f"Segmento: {escape(kind)}<br>"
                    f"Volumen: {totals[ip] / 1024:.1f} KiB"
                    for ip in ips
                ],
                hoverinfo="text",
            )
        )

    chart_height = max(430, min(760, 110 + max_lane_nodes * 32))
    return apply_chart_layout(
        fig,
        height=chart_height,
        margin=dict(l=24, r=24, t=24, b=20),
        xaxis=dict(visible=False, range=[-1.68, 1.68]),
        yaxis=dict(visible=False, range=[-1.12, 1.24]),
        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=-0.05,
            xanchor="center",
            x=0.5,
            font=dict(color=PALETTE["muted"], size=12),
        ),
    )


def ports_figure(top):
    fig = go.Figure()
    if not top:
        fig.add_annotation(
            text="Sin puertos de destino registrados todavía",
            xref="paper",
            yref="paper",
            x=0.5,
            y=0.5,
            showarrow=False,
            font=dict(family=FONT_FAMILY, size=13, color=PALETTE["muted"]),
        )
        return apply_chart_layout(
            fig,
            height=340,
            margin=dict(l=16, r=24, t=12, b=24),
            xaxis=dict(visible=False),
            yaxis=dict(visible=False),
        )

    values = [v for _, v in top][::-1]
    labels = [f"{proto}/{port}" for (port, proto), _ in top][::-1]
    fig.add_trace(
        go.Bar(
            x=values,
            y=labels,
            orientation="h",
            marker=dict(color=PALETTE["emerald"], line=dict(width=0)),
            text=[f"{v:,}" for v in values],
            textposition="outside",
            textfont=dict(family=FONT_FAMILY, color=PALETTE["muted"], size=11),
            hovertemplate="<b>%{y}</b><br>Paquetes: %{x:,}<extra></extra>",
        )
    )
    max_val = max(values) if values else 1
    return apply_chart_layout(
        fig,
        height=340,
        margin=dict(l=12, r=56, t=12, b=28),
        xaxis=dict(
            title=dict(text="Paquetes", font=dict(color=PALETTE["muted"], size=11)),
            gridcolor=PALETTE["grid"],
            zerolinecolor=PALETTE["border"],
            range=[0, max_val * 1.2],
            tickfont=dict(color=PALETTE["muted"], size=11),
        ),
        yaxis=dict(title="", tickfont=dict(color=PALETTE["text"], size=12)),
        bargap=0.3,
    )


def _style_alert_rows(df):
    def highlight(row):
        if row.get("Nivel") == "Revisar" and row.get("Estado") == "Pendiente":
            return [f"background-color: {PALETTE['warning_tint']}"] * len(row)
        return [""] * len(row)

    return df.style.apply(highlight, axis=1)


@st.fragment(run_every="2s")
def render_security(monitor):
    engine = monitor.security
    snap = engine.snapshot()

    recent = [r for r in snap["connections"] if r["Ultimo"] >= time.time() - 60]
    lan = [d for d in snap["devices"] if d["Tipo"] != "Externo"]
    external_count = sum(d["Tipo"] == "Externo" for d in snap["devices"])
    pending_review = sum(
        r["Nivel"] == "Revisar" and r["Estado"] == "Pendiente" for r in snap["alerts"]
    )
    recognized_count = sum(bool(d.get("Reconocido")) for d in lan)

    k1, k2, k3, k4 = st.columns(4)
    with k1:
        st.metric(
            "Equipos LAN observados",
            len(lan),
            delta=f"{recognized_count} reconocidos",
            delta_color="off",
            border=True,
        )
    with k2:
        st.metric(
            "Flujos activos (1 min)",
            len(recent),
            delta=f"{len(snap['connections'])} retenidos",
            delta_color="off",
            border=True,
        )
    with k3:
        st.metric(
            "Destinos externos",
            external_count,
            border=True,
        )
    with k4:
        st.metric(
            "Señales pendientes",
            pending_review,
            delta="Requiere revisión" if pending_review else "Sin alertas activas",
            delta_color="inverse" if pending_review else "normal",
            border=True,
        )

    bar_left, bar_right = st.columns([8, 4], vertical_alignment="center")
    with bar_left:
        st.caption(
            "Los nombres y reconocimientos persisten entre reinicios. "
            "Que un equipo esté reconocido o sin alertas no certifica ausencia de riesgo."
        )
    with bar_right:
        with st.container(horizontal=True, horizontal_alignment="right"):
            with st.popover("Alcance de visibilidad", icon=":material/visibility:"):
                st.markdown(
                    "La telemetría refleja únicamente el tráfico visible en la interfaz seleccionada. "
                    "Desde un equipo final normalmente se observa tráfico propio, broadcast y multicast. "
                    "Para inspeccionar el tráfico de toda la LAN se requiere captura en el router "
                    "o un puerto espejo (SPAN/mirror). El descubrimiento local detecta vecinos activos, "
                    "pero no revela su navegación."
                )

    if snap["registry_error"]:
        st.error(snap["registry_error"], icon=":material/error:")

    job = snap["job"]
    if job["running"]:
        with st.container(border=True):
            j_col, c_col = st.columns([9, 3], vertical_alignment="center")
            with j_col:
                st.progress(
                    min(job["progress"] / max(job["total"], 1), 1.0),
                    text=f"{job['message']} · {job['progress']}/{job['total']}",
                )
            with c_col:
                if st.button(
                    "Cancelar tarea",
                    icon=":material/cancel:",
                    key="cancel_discovery",
                    width="stretch",
                ):
                    engine.cancel()
    elif job["error"]:
        st.error(job["error"], icon=":material/error:")

    map_tab, inventory_tab, ports_tab, dns_tab, alerts_tab, audit_tab = st.tabs(
        [
            ":material/hub: Mapa y conexiones",
            ":material/devices: Dispositivos",
            ":material/lan: Puertos",
            ":material/dns: DNS y dominios",
            ":material/notifications_active: Alertas",
            ":material/verified_user: Auditoría y parches",
        ]
    )

    with map_tab:
        with st.container(border=True):
            f1, f2 = st.columns([5, 7], vertical_alignment="bottom")
            with f1:
                selected = st.selectbox(
                    "Filtrar por equipo",
                    ["Todos"] + sorted(d["IP"] for d in snap["devices"]),
                    key="security_host",
                )
            with f2:
                window_options = ["Último minuto", "Últimos 5 minutos", "Registros retenidos"]
                window = st.segmented_control(
                    "Periodo de flujos",
                    window_options,
                    default="Último minuto",
                    key="security_window",
                )
                window = window or "Último minuto"

        age = {
            "Último minuto": 60,
            "Últimos 5 minutos": 300,
            "Registros retenidos": float("inf"),
        }[window]
        rows = [
            r
            for r in snap["connections"]
            if time.time() - r["Ultimo"] <= age
            and (selected == "Todos" or selected in (r["Origen"], r["Destino"]))
        ]

        with st.container(border=True):
            st.markdown("**:material/hub: Topología de comunicaciones observadas**")
            st.caption(
                "Hasta 40 nodos unicast y 70 enlaces (excluye multicast/broadcast) · el grosor refleja bytes retenidos. "
                "El periodo filtra por última actividad; los bytes por flujo son acumulados."
            )
            st.plotly_chart(
                network_figure(rows, snap["devices"]),
                width="stretch",
                key="security_map",
                config={"displayModeBar": False},
            )

        with st.container(border=True):
            tbl_head, tbl_action = st.columns([8, 4], vertical_alignment="center")
            with tbl_head:
                st.markdown(f"**:material/swap_horiz: Flujos registrados ({len(rows)})**")
            if rows:
                connections = frame(sorted(rows, key=lambda r: r["Ultimo"], reverse=True))
                with tbl_action:
                    with st.container(horizontal=True, horizontal_alignment="right"):
                        st.download_button(
                            "Exportar CSV",
                            connections.to_csv(index=False).encode("utf-8-sig"),
                            file_name="conexiones.csv",
                            mime="text/csv",
                            icon=":material/download:",
                            key="export_connections",
                            on_click="ignore",
                        )
                st.dataframe(
                    connections,
                    hide_index=True,
                    width="stretch",
                    column_config={
                        "Origen": st.column_config.TextColumn("Origen", pinned=True),
                        "Destino": st.column_config.TextColumn("Destino"),
                        "Puerto_origen": st.column_config.NumberColumn("P. origen", format="%d"),
                        "Puerto_destino": st.column_config.NumberColumn("P. destino", format="%d"),
                        "Bytes": st.column_config.NumberColumn("Bytes", format="%d"),
                        "Paquetes": st.column_config.NumberColumn("Paquetes", format="%d"),
                    },
                )
            else:
                st.caption("Aún no hay conexiones para este filtro. Inicia la captura y genera tráfico.")

    with inventory_tab:
        with st.container(border=True):
            st.markdown("**:material/devices: Inventario LAN observado**")
            st.caption(
                "Inventario pasivo y por descubrimiento local. La exposición se basa en escaneo TCP activo acotado; "
                "'abierto' no confirma vulnerabilidad/CVE."
            )
            if lan:
                exp_filter = st.multiselect(
                    "Filtrar por exposición",
                    ["Muy expuesto", "Expuesto", "Moderado", "Bajo", "Sin exposición observada"],
                    default=["Muy expuesto", "Expuesto", "Moderado", "Bajo", "Sin exposición observada"],
                    key="exposure_filter",
                )
                rows = [r for r in sorted(lan, key=lambda x: (-x.get("Riesgo_score", 0), x["IP"])) if r.get("Exposicion") in exp_filter]
                st.dataframe(
                    frame(rows),
                    hide_index=True,
                    width="stretch",
                    column_config={
                        "IP": st.column_config.TextColumn("IP", pinned=True),
                        "Exposicion": st.column_config.TextColumn("Exposición"),
                        "Riesgo_score": st.column_config.NumberColumn("Score", format="%d"),
                        "Puertos_abiertos": st.column_config.ListColumn("Puertos abiertos"),
                        "Posibles_ataques": st.column_config.ListColumn("Posibles ataques"),
                        "Reconocido": st.column_config.CheckboxColumn("Reconocido"),
                        "Presencia_reciente": st.column_config.CheckboxColumn("Activo"),
                        "Bytes": st.column_config.NumberColumn("Bytes", format="%d"),
                    },
                )
            else:
                st.caption("Sin equipos LAN registrados en esta sesión.")

        mgmt_left, mgmt_right = st.columns([7, 5])
        with mgmt_left:
            with st.container(border=True, height="stretch"):
                st.markdown("**:material/badge: Identificar y clasificar dispositivo**")
                if lan:
                    device_ip = st.selectbox(
                        "Seleccionar dispositivo",
                        [row["IP"] for row in lan],
                        format_func=lambda ip: next(
                            f"{r['Nombre']} · {ip}" if r.get("Nombre") else ip
                            for r in lan
                            if r["IP"] == ip
                        ),
                        key="registry_device",
                    )
                    device = next(row for row in lan if row["IP"] == device_ip)
                    identity = f"{device_ip}_{device['MAC']}"
                    with st.form("device_registry_form", clear_on_submit=False, border=False):
                        name = st.text_input(
                            "Nombre del dispositivo",
                            value=device["Nombre"],
                            max_chars=80,
                            key=f"device_name_{identity}",
                            placeholder="Ej. Router principal, Laptop oficina",
                        )
                        notes = st.text_area(
                            "Notas operativas",
                            value=device["Notas"],
                            max_chars=500,
                            key=f"device_notes_{identity}",
                            height=88,
                        )
                        recognized = st.checkbox(
                            "Reconozco este dispositivo",
                            value=device["Reconocido"],
                            key=f"device_known_{identity}",
                        )
                        if st.form_submit_button(
                            "Guardar dispositivo",
                            type="primary",
                            icon=":material/save:",
                            disabled=bool(snap["registry_error"]),
                        ):
                            try:
                                engine.save_device(device_ip, name, notes, recognized)
                                st.success(
                                    "Dispositivo guardado. El nombre aparecerá reflejado en el mapa.",
                                    icon=":material/check_circle:",
                                )
                            except (ValueError, OSError, sqlite3.Error) as exc:
                                st.error(str(exc), icon=":material/error:")
                    st.caption(
                        "La identidad se valida por MAC + subred cuando existe MAC; sin ella, sólo por IP (reconocimiento débil)."
                    )
                else:
                    st.caption("Inicia la captura o ejecuta descubrimiento de subred para clasificar equipos.")

        with mgmt_right:
            with st.container(border=True, height="stretch"):
                st.markdown("**:material/radar: Descubrimiento de subred local**")
                networks = available_networks()
                choices = {}
                for row in networks:
                    full = ipaddress.ip_network(row["network"])
                    suggested = ipaddress.ip_network(
                        f"{row['ip']}/{max(full.prefixlen, 24)}", strict=False
                    )
                    choices[f"{row['interface']} · {suggested}"] = str(suggested)
                if choices:
                    choice = st.selectbox(
                        "Subred IPv4 privada",
                        list(choices),
                        key="discovery_network",
                    )
                    if st.button(
                        "Descubrir equipos de esta subred",
                        type="secondary",
                        icon=":material/radar:",
                        disabled=job["running"],
                        key="start_discovery",
                        width="stretch",
                    ):
                        try:
                            engine.start_discovery(choices[choice])
                            st.rerun()
                        except (ValueError, OSError) as exc:
                            st.error(str(exc), icon=":material/error:")
                    st.caption(
                        "Envía un ping por dirección y consulta la caché de vecinos "
                        "(hasta 254 hosts, 16 hilos). Equipos con ICMP bloqueado pueden no responder."
                    )
                else:
                    st.caption("No se detectaron subredes IPv4 privadas en adaptadores activos.")

        if snap["registry"]:
            with st.expander(
                f"Dispositivos guardados en registro persistente ({len(snap['registry'])})",
                icon=":material/inventory_2:",
            ):
                st.dataframe(
                    pd.DataFrame(snap["registry"])[
                        ["name", "network", "ip", "mac", "recognized", "notes"]
                    ],
                    hide_index=True,
                    width="stretch",
                    column_config={
                        "name": st.column_config.TextColumn("Nombre"),
                        "network": st.column_config.TextColumn("Subred"),
                        "ip": st.column_config.TextColumn("IP"),
                        "mac": st.column_config.TextColumn("MAC"),
                        "recognized": st.column_config.CheckboxColumn("Reconocido"),
                        "notes": st.column_config.TextColumn("Notas"),
                    },
                )
                records = {(row["network"], row["identity"]): row for row in snap["registry"]}
                f_sel, f_btn = st.columns([8, 4], vertical_alignment="bottom")
                with f_sel:
                    forget_key = st.selectbox(
                        "Dispositivo guardado",
                        list(records),
                        format_func=lambda key: f"{records[key]['name'] or 'Sin nombre'} · {key[0]} · {key[1]}",
                        key="registry_forget",
                    )
                with f_btn:
                    if st.button(
                        "Olvidar registro",
                        icon=":material/delete:",
                        key="forget_device",
                        width="stretch",
                    ):
                        try:
                            engine.registry.forget(*forget_key)
                            st.rerun()
                        except (ValueError, OSError, sqlite3.Error) as exc:
                            st.error(str(exc), icon=":material/error:")

    with ports_tab:
        with st.container(border=True):
            a1, a2, a3, a4 = st.columns([3, 2, 2, 3], vertical_alignment="bottom")
            with a1:
                enabled = st.toggle("Escaneo automático de exposición", value=snap.get("auto_scan", {}).get("enabled", True), key="auto_scan_enabled")
            with a2:
                interval = st.number_input("Intervalo (s)", min_value=60, max_value=3600, value=int(snap.get("auto_scan", {}).get("interval", 300)), step=30, key="auto_scan_interval")
            with a3:
                max_hosts = st.number_input("Hosts/ciclo", min_value=1, max_value=32, value=int(snap.get("auto_scan", {}).get("max_hosts", 8)), step=1, key="auto_scan_hosts")
            with a4:
                if st.button("Aplicar auto-escaneo", icon=":material/tune:", key="apply_auto_scan", width="stretch"):
                    engine.set_auto_scan(enabled=enabled, interval=interval, max_hosts=max_hosts)
                    st.rerun()
            st.caption("El auto-escaneo usa perfil Comunes (12) sobre dispositivos LAN observados, en lotes acotados. Es activo y puede generar logs/alertas en hosts.")

        counts = defaultdict(int)
        for row in snap["connections"]:
            counts[(row["Puerto_destino"], row["Protocolo"])] += row["Paquetes"]
        top = sorted(counts.items(), key=lambda item: item[1], reverse=True)[:15]

        p_chart, p_probe = st.columns([7, 5])
        with p_chart:
            with st.container(border=True, height="stretch"):
                st.markdown("**:material/lan: Puertos de destino más frecuentes**")
                st.caption(
                    "Puertos observados ≠ puertos abiertos. El servicio se estima por número de puerto."
                )
                st.plotly_chart(
                    ports_figure(top),
                    width="stretch",
                    key="security_ports",
                    config={"displayModeBar": False},
                )
        with p_probe:
            with st.container(border=True, height="stretch"):
                st.markdown("**:material/troubleshoot: Escaneo de vulnerabilidades por puertos**")
                targets = sorted(d["IP"] for d in lan)
                if targets:
                    target = st.selectbox("Equipo local objetivo", targets, key="port_target")
                    profile = st.selectbox(
                        "Perfil de escaneo",
                        ["Extendidos (Top 100)", "Comunes (12)", "Personalizado"],
                        key="port_profile",
                    )
                    custom_ports = ""
                    if profile == "Personalizado":
                        custom_ports = st.text_input(
                            "Puertos (ej. 22,80,443,8000-8100)",
                            key="port_custom",
                            placeholder="22,80,443",
                        )
                    if st.button(
                        "Escanear puertos",
                        type="primary",
                        icon=":material/troubleshoot:",
                        disabled=job["running"],
                        key="check_ports",
                        width="stretch",
                    ):
                        try:
                            selected_profile = profile
                            if profile == "Personalizado":
                                ports = []
                                for part in custom_ports.split(","):
                                    part = part.strip()
                                    if not part:
                                        continue
                                    if "-" in part:
                                        a, b = part.split("-", 1)
                                        start, end = int(a), int(b)
                                        if start < 1 or end > 65535 or start > end or end - start > 1024:
                                            raise ValueError("Rango inválido. Usa 1-65535 y rangos de hasta 1024 puertos.")
                                        ports.extend(range(start, end + 1))
                                    else:
                                        pv = int(part)
                                        if pv < 1 or pv > 65535:
                                            raise ValueError("Puerto fuera de rango 1-65535.")
                                        ports.append(pv)
                                ports = list(dict.fromkeys(ports))[:1024]
                                if not ports:
                                    raise ValueError("Indica al menos un puerto válido.")
                                selected_profile = "Personalizado"
                            engine.start_port_check(target, selected_profile, ports=ports if selected_profile == "Personalizado" else None)
                            st.rerun()
                        except (ValueError, OSError) as exc:
                            st.error(str(exc), icon=":material/error:")
                    st.caption(
                        "Escaneo TCP activo solo bajo demanda. 'Abierto' indica exposición, no vulnerabilidad confirmada ni CVE. "
                        "Un escaneo completo 1-65535 es muy lento/ruidoso; usa perfiles acotados."
                    )
                else:
                    st.caption("Detecta al menos un equipo LAN para ejecutar comprobaciones de puertos.")

        scans = snap.get("port_scans", {})
        vuln_rows = []
        for ip, scan in scans.items():
            exposure = scan.get("exposure", {})
            for row in scan.get("results", []):
                if row.get("Estado") == "Abierto":
                    vuln_rows.append({
                        "IP": ip, "Exposicion": exposure.get("level", ""), "Score": exposure.get("score", 0),
                        "Puerto": row["Puerto"], "Servicio": row.get("Servicio", ""), "Riesgo": row.get("Riesgo", ""),
                        "Posibles_ataques": ", ".join(row.get("Posibles_ataques", [])), "Nota": row.get("Nota", ""),
                    })
        if vuln_rows:
            with st.container(border=True):
                st.markdown("**:material/gpp_maybe: Dispositivos vulnerables/expuestos**")
                vuln_df = pd.DataFrame(vuln_rows).sort_values(["Score", "IP", "Puerto"], ascending=[False, True, True])
                only_high = st.toggle("Solo Muy expuesto/Expuesto", value=True, key="only_high_exposure")
                if only_high:
                    vuln_df = vuln_df[vuln_df["Exposicion"].isin(["Muy expuesto", "Expuesto"])]
                st.dataframe(
                    vuln_df,
                    hide_index=True,
                    width="stretch",
                    column_config={"Puerto": st.column_config.NumberColumn("Puerto", format="%d"), "Score": st.column_config.NumberColumn("Score", format="%d")},
                )

        if snap["ports"]:
            with st.container(border=True):
                ports_df = frame(snap["ports"])
                open_df = ports_df[ports_df["Estado"] == "Abierto"] if "Estado" in ports_df else ports_df
                st.markdown(f"**:material/list_alt: Resultados del último escaneo TCP** ({len(open_df)} abiertos / {len(ports_df)} probados)")
                if not open_df.empty:
                    st.warning("Puertos abiertos detectados. Revisa servicio, necesidad, parcheo y exposición. 'Abierto' no confirma vulnerabilidad.", icon=":material/warning:")
                st.dataframe(
                    ports_df,
                    hide_index=True,
                    width="stretch",
                    column_config={"Puerto": st.column_config.NumberColumn("Puerto", format="%d")},
                )

    with dns_tab:
        with st.container(border=True):
            st.markdown("**:material/dns: Consultas y respuestas DNS observadas**")
            query = (
                st.text_input(
                    "Filtrar dominio o IP cliente",
                    key="dns_filter",
                    placeholder="Ej. example.org o 192.168.1.10",
                )
                .strip()
                .lower()
            )
            dns_rows = [
                r
                for r in snap["dns"]
                if not query or query in r["Dominio"].lower() or query in r["Cliente"]
            ]
            st.caption(
                "Tráfico DNS visible en puerto 53. No sustituye un historial completo: "
                "caché local y DNS cifrado (DoH/DoT) no son visibles; HTTPS oculta rutas y contenido."
            )
            if dns_rows:
                st.dataframe(
                    frame(dns_rows),
                    hide_index=True,
                    width="stretch",
                    column_config={
                        "Dominio": st.column_config.TextColumn("Dominio", pinned=True),
                    },
                )
            else:
                st.caption("Sin registros DNS coincidentes con el filtro actual.")

    with alerts_tab:
        ctrl_left, ctrl_right = st.columns([8, 4], vertical_alignment="center")
        with ctrl_left:
            pending_only = st.toggle(
                "Mostrar sólo señales pendientes",
                value=True,
                key="pending_alerts",
            )
        with ctrl_right:
            with st.container(horizontal=True, horizontal_alignment="right"):
                st.download_button(
                    "Exportar informe JSON",
                    engine.export_json(),
                    file_name="informe_red.json",
                    mime="application/json",
                    icon=":material/download:",
                    key="security_report",
                    on_click="ignore",
                )

        alerts = [r for r in snap["alerts"] if not pending_only or r["Estado"] == "Pendiente"]
        with st.container(border=True):
            st.markdown(f"**:material/notifications_active: Registro de señales ({len(alerts)})**")
            if alerts:
                alerts_df = frame(alerts)
                st.dataframe(
                    _style_alert_rows(alerts_df),
                    hide_index=True,
                    width="stretch",
                    column_config={
                        "ID": None,
                        "Nivel": st.column_config.TextColumn("Nivel"),
                        "Regla": st.column_config.TextColumn("Regla"),
                        "IP": st.column_config.TextColumn("Equipo"),
                        "Estado": st.column_config.TextColumn("Estado"),
                    },
                )
                alert_by_id = {row["ID"]: row for row in alerts}
                a_sel, a_btn = st.columns([8, 4], vertical_alignment="bottom")
                with a_sel:
                    alert_id = st.selectbox(
                        "Alerta a gestionar",
                        list(alert_by_id),
                        format_func=lambda value: (
                            f"{alert_by_id[value]['Regla']} · "
                            f"{alert_by_id[value]['IP']} · {value[:8]}"
                        ),
                        key="alert_review",
                    )
                with a_btn:
                    if st.button(
                        "Marcar como revisada",
                        type="primary",
                        icon=":material/check_circle:",
                        key="review_alert",
                        width="stretch",
                    ):
                        engine.review_alert(alert_id)
                        st.rerun()
            else:
                st.caption(
                    "Sin señales coincidentes con este filtro. "
                    "Revisar una alerta no desactiva avisos futuros."
                )

        with st.expander("Reglas heurísticas activas y criterios", icon=":material/info:"):
            st.markdown(
                "- **Dispositivo nuevo:** primer avistamiento confirmado de una IP LAN no reconocida.\n"
                "- **Cambio de MAC:** asociación de una nueva dirección física a una IP LAN observada.\n"
                "- **Posible barrido TCP:** 20 o más puertos TCP SYN sin ACK hacia un mismo destino en 10 s.\n"
                "- **Servicio sin cifrado habitual:** tráfico saliente LAN hacia FTP (21) o Telnet (23).\n\n"
                "Deduplicación de 60 s por regla y origen. Son indicadores heurísticos, no diagnósticos definitivos."
            )

    with audit_tab:
        render_audit(engine, snap, lan)

    if not job["running"] and job["total"]:
        st.caption(f"Última tarea de red: {job['message']} ({job['progress']}/{job['total']})")
