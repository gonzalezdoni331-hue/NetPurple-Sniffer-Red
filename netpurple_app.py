import csv
import os
import threading
import time
from datetime import datetime
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from scapy.all import sniff, IP, TCP, UDP, DNS, DNSQR
from streamlit_option_menu import option_menu

# ---------------------------------------------------------
# CONFIGURACIÓN DE PÁGINA Y ESTILOS CSS
# ---------------------------------------------------------
st.set_page_config(
    page_title="NetPurple Enterprise | Traffic Intelligence",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;600&display=swap');

    html, body, [class*="css"] {
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
    }
    .stApp {
        background-color: #090710;
        color: #f1f5f9;
    }
    [data-testid="stSidebar"] {
        background-color: #0e0b1a;
        border-right: 1px solid #231942;
    }
    /* Ocultar elementos nativos innecesarios */
    #MainMenu {visibility: hidden;}
    footer {visibility: hidden;}
    header {background-color: transparent !important;}

    /* Cabecera Principal */
    .header-container {
        background: linear-gradient(90deg, #130e24 0%, #1c1336 100%);
        border: 1px solid #2e1d59;
        border-radius: 8px;
        padding: 16px 24px;
        margin-bottom: 20px;
        display: flex;
        justify-content: space-between;
        align-items: center;
    }
    .header-title {
        font-size: 1.25rem;
        font-weight: 700;
        color: #ffffff;
        letter-spacing: 0.04em;
        text-transform: uppercase;
    }
    .header-subtitle {
        font-size: 0.8rem;
        color: #94a3b8;
        margin-top: 2px;
    }
    .status-badge {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.75rem;
        padding: 5px 12px;
        border-radius: 4px;
        font-weight: 600;
        letter-spacing: 0.05em;
    }
    .status-active {
        background-color: rgba(147, 51, 234, 0.15);
        border: 1px solid #9333ea;
        color: #d8b4fe;
    }
    .status-paused {
        background-color: rgba(71, 85, 105, 0.2);
        border: 1px solid #475569;
        color: #94a3b8;
    }

    /* Tarjetas KPI */
    .metric-card {
        background-color: #110d20;
        border: 1px solid #241942;
        border-top: 3px solid #8b5cf6;
        border-radius: 6px;
        padding: 14px 18px;
    }
    .metric-title {
        font-size: 0.7rem;
        font-weight: 600;
        color: #94a3b8;
        text-transform: uppercase;
        letter-spacing: 0.08em;
    }
    .metric-value {
        font-family: 'JetBrains Mono', monospace;
        font-size: 1.5rem;
        font-weight: 700;
        color: #ffffff;
        margin-top: 6px;
    }

    /* Títulos de sección */
    .panel-title {
        font-size: 0.82rem;
        font-weight: 600;
        color: #c4b5fd;
        text-transform: uppercase;
        letter-spacing: 0.08em;
        border-bottom: 1px solid #231942;
        padding-bottom: 8px;
        margin-top: 16px;
        margin-bottom: 14px;
    }

    /* Botones */
    div.stButton > button, div.stDownloadButton > button {
        background-color: #5b21b6;
        color: #ffffff;
        border: 1px solid #7c3aed;
        border-radius: 5px;
        font-size: 0.82rem;
        font-weight: 500;
        transition: all 0.2s ease;
    }
    div.stButton > button:hover, div.stDownloadButton > button:hover {
        background-color: #6d28d9;
        border-color: #a78bfa;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# ---------------------------------------------------------
# CONSTANTES Y LÓGICA DEL SNIFFER EN SEGUNDO PLANO
# ---------------------------------------------------------
ARCHIVO_CSV = "captura.csv"
INTERVALO_REFRESH = 3
ENCABEZADOS = [
    "hora",
    "ip_origen",
    "ip_destino",
    "protocolo",
    "puerto_origen",
    "puerto_destino",
    "servicio",
    "dominio_dns",
    "bytes",
    "flags_tcp",
    "direccion",
]

PUERTOS_WEB = {
    80: "HTTP",
    443: "HTTPS",
    53: "DNS",
}

csv_lock = threading.Lock()


def inicializar_csv():
    if not os.path.exists(ARCHIVO_CSV) or os.path.getsize(ARCHIVO_CSV) == 0:
        with csv_lock:
            with open(ARCHIVO_CSV, mode="w", newline="", encoding="utf-8") as f:
                csv.writer(f).writerow(ENCABEZADOS)


def extraer_dominio(paquete):
    if paquete.haslayer(DNS) and paquete.haslayer(DNSQR):
        qname = paquete[DNSQR].qname
        if isinstance(qname, bytes):
            return qname.decode("utf-8", errors="ignore").rstrip(".")
    return ""


def determinar_direccion(ip_src):
    if ip_src.startswith(("192.168.", "10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.2", "172.3")):
        return "SALIENTE"
    return "ENTRANTE"


def procesar_paquete_bg(paquete):
    if not paquete.haslayer(IP):
        return

    if paquete.haslayer(TCP):
        proto = "TCP"
        sport, dport = paquete[TCP].sport, paquete[TCP].dport
        flags = str(paquete[TCP].flags)
    elif paquete.haslayer(UDP):
        proto = "UDP"
        sport, dport = paquete[UDP].sport, paquete[UDP].dport
        flags = "QUIC" if (sport == 443 or dport == 443) else "UDP"
    else:
        return

    if dport in PUERTOS_WEB:
        servicio = PUERTOS_WEB[dport]
    elif sport in PUERTOS_WEB:
        servicio = PUERTOS_WEB[sport]
    else:
        return

    dominio = extraer_dominio(paquete)
    tamano = len(paquete)
    hora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ip_src = paquete[IP].src
    ip_dst = paquete[IP].dst
    direccion = determinar_direccion(ip_src)

    with csv_lock:
        with open(ARCHIVO_CSV, mode="a", newline="", encoding="utf-8") as f:
            csv.writer(f).writerow([
                hora, ip_src, ip_dst, proto, sport, dport, servicio, dominio, tamano, flags, direccion
            ])


@st.cache_resource
def iniciar_motor_captura():
    inicializar_csv()
    hilo = threading.Thread(
        target=lambda: sniff(
            filter="tcp port 80 or tcp port 443 or udp port 443 or udp port 53",
            prn=procesar_paquete_bg,
            store=False,
        ),
        daemon=True,
    )
    hilo.start()
    return hilo


# Arrancar sniffer automáticamente una sola vez
iniciar_motor_captura()

# ---------------------------------------------------------
# CATEGORIZACIÓN DE DOMINIOS
# ---------------------------------------------------------
PATRONES_STREAMING = ("youtube", "ytimg", "googlevideo", "twitch", "netflix", "nflxvideo", "spotify", "vimeo")
PATRONES_SOCIAL = ("instagram", "cdninstagram", "fbcdn", "facebook", "tiktok", "tiktokv", "discord", "reddit", "x.com", "twimg", "whatsapp")
PATRONES_INFRA = ("dns", "arpa", "ntp", "time.", "ocsp", "crl", "telemetry", "metrics", "gstatic", "cloudflare", "akamai", "msftconnecttest")


def categorizar_dominio(dominio: str) -> str:
    d = (dominio or "").strip().lower()
    if not d:
        return "Sin Registro DNS"
    if any(p in d for p in PATRONES_STREAMING):
        return "Streaming & Media"
    if any(p in d for p in PATRONES_SOCIAL):
        return "Redes Sociales"
    if any(p in d for p in PATRONES_INFRA):
        return "Infraestructura & CDN"
    return "Navegación General"


# ---------------------------------------------------------
# BARRA LATERAL DE NAVEGACIÓN Y CONTROLES
# ---------------------------------------------------------
with st.sidebar:
    st.markdown("### NETPURPLE CORE")
    st.caption("Network Telemetry & Web Sniffer v2.4")
    st.markdown("---")

    vista_activa = option_menu(
        menu_title=None,
        options=[
            "Monitor en Vivo",
            "Analítica y Espectro",
            "Dominios y Categorías",
            "Inspector de Nodos",
            "Auditoría de Seguridad",
        ],
        icons=["activity", "bar-chart-line", "globe", "hdd-network", "shield-check"],
        default_index=0,
        styles={
            "container": {"padding": "0!important", "background-color": "#0e0b1a"},
            "icon": {"color": "#a855f7", "font-size": "15px"},
            "nav-link": {
                "font-size": "13.5px",
                "text-align": "left",
                "margin": "3px 0px",
                "color": "#cbd5e1",
                "border-radius": "6px",
                "padding": "9px 12px",
            },
            "nav-link-selected": {
                "background-color": "#241445",
                "color": "#ffffff",
                "font-weight": "600",
                "border-left": "3px solid #a855f7",
            },
        },
    )

    st.markdown("---")
    st.markdown("**CONTROLES DE SESIÓN**")

    auto_refresh = st.toggle("Actualización automática (3s)", value=True)

    col_sb1, col_sb2 = st.columns(2)
    with col_sb1:
        if st.button("Refrescar", use_container_width=True):
            st.rerun()
    with col_sb2:
        if st.button("Limpiar Log", use_container_width=True):
            with csv_lock:
                with open(ARCHIVO_CSV, mode="w", newline="", encoding="utf-8") as f:
                    csv.writer(f).writerow(ENCABEZADOS)
            st.rerun()

    st.markdown("---")
    st.markdown("**FILTROS GLOBALES**")
    filtro_servicio = st.selectbox("Protocolo / Servicio", ["Todos", "HTTPS", "HTTP", "DNS"])
    filtro_direccion = st.selectbox("Dirección de Flujo", ["Todas", "SALIENTE", "ENTRANTE"])
    busqueda_global = st.text_input("Buscar IP o Dominio", placeholder="Ej. youtube, 192.168...")

# ---------------------------------------------------------
# LECTURA Y PROCESAMIENTO DE DATOS
# ---------------------------------------------------------
with csv_lock:
    try:
        df = pd.read_csv(ARCHIVO_CSV, dtype=str, on_bad_lines="skip").fillna("")
    except Exception:
        df = pd.DataFrame(columns=ENCABEZADOS)

for col in ENCABEZADOS:
    if col not in df.columns:
        df[col] = ""

df["bytes_num"] = pd.to_numeric(df["bytes"], errors="coerce").fillna(0).astype(int)
df["categoria"] = df["dominio_dns"].apply(categorizar_dominio)

# Aplicar filtros laterales
df_view = df.copy()
if filtro_servicio != "Todos":
    df_view = df_view[df_view["servicio"] == filtro_servicio]
if filtro_direccion != "Todas":
    df_view = df_view[df_view["direccion"] == filtro_direccion]
if busqueda_global.strip():
    q = busqueda_global.strip().lower()
    df_view = df_view[
        df_view["dominio_dns"].str.lower().str.contains(q, na=False)
        | df_view["ip_origen"].str.lower().str.contains(q, na=False)
        | df_view["ip_destino"].str.lower().str.contains(q, na=False)
    ]

# Botón de exportación en barra lateral una vez filtrado
with st.sidebar:
    cols_export = [c for c in ENCABEZADOS if c in df_view.columns]
    csv_export = df_view[cols_export].to_csv(index=False).encode("utf-8")
    st.download_button(
        label=f"Exportar CSV ({len(df_view)} filas)",
        data=csv_export,
        file_name=f"netpurple_export_{datetime.now().strftime('%H%M%S')}.csv",
        mime="text/csv",
        disabled=df_view.empty,
        use_container_width=True,
    )

# ---------------------------------------------------------
# CABECERA SUPERIOR Y MÉTRICAS KPI
# ---------------------------------------------------------
badge_html = (
    '<span class="status-badge status-active">CAPTURA EN VIVO // AUTO-SYNC 3S</span>'
    if auto_refresh
    else '<span class="status-badge status-paused">CAPTURA EN VIVO // VISTA PAUSADA</span>'
)

st.markdown(
    f"""
    <div class="header-container">
        <div>
            <div class="header-title">NETPURPLE ENTERPRISE // {vista_activa}</div>
            <div class="header-subtitle">Inspección profunda de tráfico HTTP, HTTPS (TLS/QUIC) y resolución DNS en tiempo real</div>
        </div>
        <div>{badge_html}</div>
    </div>
    """,
    unsafe_allow_html=True,
)

if df.empty:
    st.info("Motor de captura iniciado. Abre un navegador o reproduce un video en YouTube para comenzar a visualizar paquetes.")
    if auto_refresh:
        time.sleep(INTERVALO_REFRESH)
        st.rerun()
    st.stop()

# KPIs superiores
total_pkts = len(df_view)
total_mb = df_view["bytes_num"].sum() / (1024 * 1024)
https_count = len(df_view[df_view["servicio"] == "HTTPS"])
dns_count = len(df_view[df_view["servicio"] == "DNS"])
dom_unicos = df_view[df_view["dominio_dns"] != ""]["dominio_dns"].nunique()
nodos_unicos = df_view["ip_destino"].nunique()

k1, k2, k3, k4, k5, k6 = st.columns(6)
metricas = [
    (k1, "Paquetes Totales", f"{total_pkts:,}"),
    (k2, "Volumen Transferido", f"{total_mb:.2f} MB"),
    (k3, "Tráfico HTTPS", f"{https_count:,}"),
    (k4, "Consultas DNS", f"{dns_count:,}"),
    (k5, "Dominios Únicos", f"{dom_unicos}"),
    (k6, "Endpoints Activos", f"{nodos_unicos}"),
]
for col, titulo, valor in metricas:
    with col:
        st.markdown(
            f'<div class="metric-card"><div class="metric-title">{titulo}</div><div class="metric-value">{valor}</div></div>',
            unsafe_allow_html=True,
        )

# Configuración base para gráficas Plotly de alta nitidez
PLOTLY_LAYOUT = dict(
    paper_bgcolor="#0e0b1a",
    plot_bgcolor="#0e0b1a",
    font=dict(family="Inter, sans-serif", color="#cbd5e1", size=12),
    margin=dict(l=20, r=20, t=35, b=20),
    hovermode="x unified",
    xaxis=dict(showgrid=True, gridcolor="#1e1638", zeroline=False),
    yaxis=dict(showgrid=True, gridcolor="#1e1638", zeroline=False),
)

# ---------------------------------------------------------
# MÓDULO 1: MONITOR EN VIVO
# ---------------------------------------------------------
if vista_activa == "Monitor en Vivo":
    st.markdown('<div class="panel-title">Flujo de Paquetes en Tiempo Real (Últimos 250 registros)</div>', unsafe_allow_html=True)

    tabla = df_view.tail(250).iloc[::-1].copy()
    cols_mostrar = [
        "hora", "direccion", "servicio", "protocolo",
        "ip_origen", "puerto_origen", "ip_destino", "puerto_destino",
        "flags_tcp", "bytes_num", "dominio_dns", "categoria"
    ]
    st.dataframe(
        tabla[cols_mostrar].rename(
            columns={
                "hora": "Timestamp",
                "direccion": "Flujo",
                "servicio": "Servicio",
                "protocolo": "Proto",
                "ip_origen": "IP Origen",
                "puerto_origen": "P. Orig",
                "ip_destino": "IP Destino",
                "puerto_destino": "P. Dest",
                "flags_tcp": "Flags / Modo",
                "bytes_num": "Bytes",
                "dominio_dns": "Dominio DNS",
                "categoria": "Categoría",
            }
        ),
        use_container_width=True,
        height=520,
        hide_index=True,
    )

# ---------------------------------------------------------
# MÓDULO 2: ANALÍTICA Y ESPECTRO
# ---------------------------------------------------------
elif vista_activa == "Analítica y Espectro":
    st.markdown('<div class="panel-title">Telemetría de Ancho de Banda y Distribución de Canales</div>', unsafe_allow_html=True)

    c_graf1, c_graf2 = st.columns([1.8, 1.2])

    with c_graf1:
        serie_bw = df_view.groupby("hora", as_index=False)["bytes_num"].sum().tail(90)
        serie_bw["KB"] = (serie_bw["bytes_num"] / 1024).round(2)

        fig_area = go.Figure()
        fig_area.add_trace(
            go.Scatter(
                x=serie_bw["hora"],
                y=serie_bw["KB"],
                mode="lines",
                line=dict(color="#a855f7", width=2.5, shape="spline"),
                fill="tozeroy",
                fillcolor="rgba(139, 92, 246, 0.25)",
                name="Throughput (KB/s)",
            )
        )
        fig_area.update_layout(
            **PLOTLY_LAYOUT,
            title=dict(text="Throughput de Red por Segundo (KB/s)", font=dict(size=14, color="#f8fafc")),
            height=360,
            yaxis_title="Kilobytes (KB)",
        )
        st.plotly_chart(fig_area, use_container_width=True, config={"displayModeBar": False})

    with c_graf2:
        def definir_canal(row):
            if row["servicio"] == "DNS":
                return "Puerto 53 (DNS)"
            if row["servicio"] == "HTTP":
                return "Puerto 80 (HTTP)"
            if row["protocolo"] == "UDP":
                return "Puerto 443 (QUIC/UDP)"
            return "Puerto 443 (TLS/TCP)"

        df_view["canal"] = df_view.apply(definir_canal, axis=1)
        resumen_canal = df_view.groupby("canal", as_index=False)["bytes_num"].sum()
        resumen_canal["KB"] = (resumen_canal["bytes_num"] / 1024).round(2)

        fig_donut = go.Figure(
            data=[
                go.Pie(
                    labels=resumen_canal["canal"],
                    values=resumen_canal["KB"],
                    hole=0.58,
                    marker=dict(colors=["#7c3aed", "#a855f7", "#c084fc", "#4f46e5"], line=dict(color="#090710", width=2)),
                    textinfo="label+percent",
                    textfont=dict(size=11, color="#f1f5f9"),
                )
            ]
        )
        fig_donut.update_layout(
            paper_bgcolor="#0e0b1a",
            plot_bgcolor="#0e0b1a",
            font=dict(family="Inter, sans-serif", color="#cbd5e1"),
            title=dict(text="Distribución por Canal de Transporte", font=dict(size=14, color="#f8fafc")),
            showlegend=False,
            height=360,
            margin=dict(l=20, r=20, t=40, b=20),
        )
        st.plotly_chart(fig_donut, use_container_width=True, config={"displayModeBar": False})

    st.markdown('<div class="panel-title">Comparativa de Tráfico Entrante vs Saliente</div>', unsafe_allow_html=True)
    flujo_tiempo = df_view.groupby(["hora", "direccion"], as_index=False)["bytes_num"].sum().tail(120)
    flujo_tiempo["KB"] = (flujo_tiempo["bytes_num"] / 1024).round(2)

    fig_flujo = px.bar(
        flujo_tiempo,
        x="hora",
        y="KB",
        color="direccion",
        barmode="group",
        color_discrete_map={"ENTRANTE": "#9333ea", "SALIENTE": "#38bdf8"},
    )
    fig_flujo.update_layout(
        **PLOTLY_LAYOUT,
        title=dict(text="Balance de Carga: Descarga (Entrante) vs Subida (Saliente)", font=dict(size=14, color="#f8fafc")),
        height=300,
        yaxis_title="Kilobytes (KB)",
        xaxis_title="",
        legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1),
    )
    st.plotly_chart(fig_flujo, use_container_width=True, config={"displayModeBar": False})

# ---------------------------------------------------------
# MÓDULO 3: DOMINIOS Y CATEGORÍAS
# ---------------------------------------------------------
elif vista_activa == "Dominios y Categorías":
    st.markdown('<div class="panel-title">Clasificación Inteligente de Dominios Consultados</div>', unsafe_allow_html=True)

    df_dom = df_view[df_view["dominio_dns"] != ""].copy()
    if df_dom.empty:
        st.info("No se han capturado resoluciones DNS en el filtro actual. Abre una pestaña nueva o recarga un sitio con Ctrl + F5.")
    else:
        col_cat1, col_cat2 = st.columns([1.2, 1.5])

        resumen_cat = (
            df_dom.groupby("categoria", as_index=False)
            .agg(
                Dominios_Unicos=("dominio_dns", "nunique"),
                Consultas=("dominio_dns", "count"),
            )
            .sort_values(by="Consultas", ascending=False)
        )

        with col_cat1:
            fig_cat = px.bar(
                resumen_cat,
                x="Consultas",
                y="categoria",
                orientation="h",
                color="Consultas",
                color_continuous_scale=["#4c1d95", "#7c3aed", "#c084fc"],
            )
            fig_cat.update_layout(
                **PLOTLY_LAYOUT,
                title=dict(text="Consultas DNS por Categoría", font=dict(size=14, color="#f8fafc")),
                coloraxis_showscale=False,
                height=300,
                yaxis_title="",
                xaxis_title="Cantidad de Consultas",
            )
            st.plotly_chart(fig_cat, use_container_width=True, config={"displayModeBar": False})

        with col_cat2:
            st.dataframe(
                resumen_cat.rename(columns={"categoria": "Categoría", "Dominios_Unicos": "Dominios Únicos"}),
                use_container_width=True,
                height=300,
                hide_index=True,
            )

        st.markdown('<div class="panel-title">Desglose Detallado de Dominios</div>', unsafe_allow_html=True)
        cat_filtro = st.selectbox("Filtrar por categoría:", ["Todas"] + sorted(df_dom["categoria"].unique()))
        df_dom_filtrado = df_dom if cat_filtro == "Todas" else df_dom[df_dom["categoria"] == cat_filtro]

        tabla_dom = (
            df_dom_filtrado.groupby(["dominio_dns", "categoria"], as_index=False)
            .size()
            .rename(columns={"dominio_dns": "Dominio", "categoria": "Categoría", "size": "Frecuencia"})
            .sort_values(by="Frecuencia", ascending=False)
        )
        st.dataframe(tabla_dom, use_container_width=True, height=320, hide_index=True)

# ---------------------------------------------------------
# MÓDULO 4: INSPECTOR DE NODOS
# ---------------------------------------------------------
elif vista_activa == "Inspector de Nodos":
    st.markdown('<div class="panel-title">Análisis Individual de Servidores Remotos (IP Destino)</div>', unsafe_allow_html=True)

    top_servidores = (
        df_view.groupby("ip_destino", as_index=False)["bytes_num"]
        .sum()
        .sort_values(by="bytes_num", ascending=True)
        .tail(12)
    )
    top_servidores["KB"] = (top_servidores["bytes_num"] / 1024).round(2)

    fig_nodos = px.bar(
        top_servidores,
        x="KB",
        y="ip_destino",
        orientation="h",
        color="KB",
        color_continuous_scale=["#3b0764", "#7e22ce", "#d8b4fe"],
    )
    fig_nodos.update_layout(
        **PLOTLY_LAYOUT,
        title=dict(text="Top 12 Endpoints por Volumen de Datos (KB)", font=dict(size=14, color="#f8fafc")),
        coloraxis_showscale=False,
        height=320,
        yaxis_title="Dirección IP",
        xaxis_title="Kilobytes (KB)",
    )
    st.plotly_chart(fig_nodos, use_container_width=True, config={"displayModeBar": False})

    lista_ips = sorted(df_view["ip_destino"].unique())
    ip_sel = st.selectbox("Seleccionar Endpoint para auditoría de paquetes:", lista_ips)
    df_ip = df_view[df_view["ip_destino"] == ip_sel]

    n1, n2, n3, n4 = st.columns(4)
    n1.metric("Paquetes Intercambiados", len(df_ip))
    n2.metric("Datos Totales", f"{df_ip['bytes_num'].sum() / 1024:.2f} KB")
    n3.metric("Protocolos", ", ".join(df_ip["protocolo"].unique()))
    n4.metric("Puertos Remotos", ", ".join(df_ip["puerto_destino"].unique()))

    st.dataframe(
        df_ip[["hora", "direccion", "ip_origen", "puerto_origen", "puerto_destino", "servicio", "flags_tcp", "bytes_num", "dominio_dns"]].tail(100),
        use_container_width=True,
        height=260,
        hide_index=True,
    )

# ---------------------------------------------------------
# MÓDULO 5: AUDITORÍA DE SEGURIDAD
# ---------------------------------------------------------
elif vista_activa == "Auditoría de Seguridad":
    st.markdown('<div class="panel-title">Postura de Cifrado y Salud de Transporte</div>', unsafe_allow_html=True)

    http_plano = df_view[df_view["servicio"] == "HTTP"]
    resets_tcp = df_view[df_view["flags_tcp"].str.contains("R", na=False)]
    ratio_cifrado = (https_count / total_pkts * 100) if total_pkts > 0 else 0

    s1, s2, s3 = st.columns(3)
    with s1:
        st.markdown("**Ratio de Tráfico Cifrado (TLS/QUIC)**")
        st.progress(min(int(ratio_cifrado), 100))
        st.caption(f"{ratio_cifrado:.1f}% de los paquetes utilizan canales seguros (Puerto 443).")

    with s2:
        st.markdown("**Exposición en Texto Plano (HTTP Puerto 80)**")
        if http_plano.empty:
            st.success("Sin tráfico HTTP no cifrado detectado.")
        else:
            st.warning(f"Se detectaron {len(http_plano)} paquetes sin cifrar en puerto 80.")

    with s3:
        st.markdown("**Integridad de Sesiones TCP (Flags RST)**")
        if resets_tcp.empty:
            st.success("Sin reinicios abruptos de conexión (0 flags RST).")
        else:
            st.info(f"Se registraron {len(resets_tcp)} paquetes con bandera RST.")

    if not http_plano.empty:
        st.markdown('<div class="panel-title">Detalle de Tráfico HTTP No Cifrado</div>', unsafe_allow_html=True)
        st.dataframe(
            http_plano[["hora", "ip_origen", "ip_destino", "puerto_destino", "bytes_num", "dominio_dns"]],
            use_container_width=True,
            hide_index=True,
        )

# ---------------------------------------------------------
# BUCLE DE ACTUALIZACIÓN AUTOMÁTICA
# ---------------------------------------------------------
if auto_refresh:
    time.sleep(INTERVALO_REFRESH)
    st.rerun()