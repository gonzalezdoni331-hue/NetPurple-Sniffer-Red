Markdown
# NetPurple Enterprise // Web & DNS Traffic Analyzer

Herramienta de monitoreo y análisis visual de tráfico web (`HTTP`, `HTTPS` sobre TCP/QUIC) y consultas `DNS` en tiempo real, desarrollada en **Python** con **Scapy**, **Streamlit** y **Plotly**.

## Vista previa

![Vista previa de NetPurple Enterprise](assets/captura-panel.png)

## Características principales

* **Captura unificada en segundo plano:** El motor de captura con Scapy inicia automáticamente al lanzar la aplicación en un hilo independiente, registrando paquetes en `captura.csv` de forma segura.
* **Filtrado enfocado en tráfico web:** Filtra tráfico en puertos `80` (HTTP), `443` (HTTPS TCP/UDP-QUIC) y `53` (DNS) para reducir el ruido de red.
* **Cinco módulos de análisis en el panel lateral:**
  * **Monitor en Vivo:** Tabla de paquetes recientes con dirección (`SALIENTE` / `ENTRANTE`), puertos, flags TCP, tamaño en bytes y dominio DNS.
  * **Analítica y Espectro:** Gráfica de throughput por segundo (KB/s), distribución por canal de transporte y balance entrante vs. saliente.
  * **Dominios y Categorías:** Agrupación automática de dominios detectados (`Streaming & Media`, `Redes Sociales`, `Infraestructura & CDN`, `Navegación General`) y ranking de consultas DNS.
  * **Inspector de Nodos:** Ranking de endpoints por volumen de datos y desglose detallado de paquetes por IP destino.
  * **Auditoría de Seguridad:** Indicador de ratio de tráfico cifrado, detección de tráfico HTTP en texto plano (puerto 80) y registro de flags TCP `RST`.
* **Controles de sesión:** Actualización automática configurable cada 3 segundos, limpieza de log para nuevas sesiones y exportación a CSV de los registros filtrados.

## Requisitos previos (Windows)

1. **Python 3.10+** instalado.
2. **Npcap** instalado en el sistema (requerido por Scapy para capturar paquetes en Windows).
3. Ejecutar la consola o **Visual Studio Code como Administrador** para contar con permisos de captura de red.

## Instalación

Clona el repositorio y entra a la carpeta del proyecto:

```bash
git clone [https://github.com/gonzalezdoni331-hue/NetPurple-Sniffer-Red.git](https://github.com/gonzalezdoni331-hue/NetPurple-Sniffer-Red.git)
cd NetPurple-Sniffer-Red
Instala las dependencias:

Bash
pip install -r requirements.txt
Ejecución
Con VS Code o tu terminal abierta como Administrador, ejecuta un solo comando:

Bash
streamlit run netpurple_app.py
Se abrirá automáticamente la interfaz web en tu navegador (http://localhost:8501).

Uso responsable
Este proyecto fue creado con fines educativos y de aprendizaje en redes y ciberseguridad. Utilízalo únicamente en redes y dispositivos propios o sobre los que cuentes con autorización explícita.
