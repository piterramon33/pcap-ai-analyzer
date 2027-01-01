# PCAP AI Analyzer

[![tests](https://github.com/piterramon33/pcap-ai-analyzer/actions/workflows/tests.yml/badge.svg)](https://github.com/piterramon33/pcap-ai-analyzer/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

**Español** · [English](README.en.md)

Analizador de capturas de red con IA. Subís un archivo `.pcap` o `.pcapng` y la aplicación muestra métricas de tráfico y los sitios contactados por TLS, marca patrones de DNS poco habituales y posibles escaneos de puertos y conexiones periódicas con reglas explicadas, y genera un informe en castellano con un LLM. El informe trae hallazgos, severidad y un próximo paso de verificación.

Al modelo **solo le llega un resumen agregado en JSON**, nunca paquetes. Además se le exige lenguaje prudente: *posible*, *requiere verificación*.

![Recorrido por la app: portada y el informe de una captura sintética](docs/demo.gif)

## Contenido

- [Qué hace](#qué-hace)
- [Capturas de pantalla](#capturas-de-pantalla)
- [Arquitectura](#arquitectura)
- [Instalación (Windows / PowerShell)](#instalación-windows--powershell)
- [Uso](#uso)
- [Modo demo y Docker](#modo-demo-y-docker)
- [Cómo se calculan las métricas](#cómo-se-calculan-las-métricas)
- [Reglas de DNS](#reglas-de-dns)
- [Reglas de TCP](#reglas-de-tcp)
- [Informe con LLM](#informe-con-llm)
- [Por qué Scapy (y no pyshark)](#por-qué-scapy-y-no-pyshark)
- [Tests](#tests)
- [Estructura del proyecto](#estructura-del-proyecto)
- [Limitaciones](#limitaciones)

## Qué hace

| Área | Detalle |
|---|---|
| Subida | `.pcap` y `.pcapng`, límite configurable (100 MB por defecto). Se valida la extensión y la firma (magic bytes). El archivo se borra al terminar el análisis, también si falla. |
| Métricas | Cantidad de paquetes, bytes, duración, distribución por protocolo, top 10 IP por bytes, top 10 conexiones (IP, puerto, protocolo), top consultas DNS, top sitios contactados por TLS (SNI) y picos de tráfico por segundo. |
| DNS | Tres reglas simples y explicadas: dominios muy largos, alta tasa de NXDOMAIN por cliente y muchas consultas a un mismo dominio en poco tiempo. |
| TCP | Dos reglas: posible escaneo de puertos (un origen que intenta conectarse a muchos puertos de un mismo destino en poco tiempo, con cuántos contestaron) y conexiones periódicas (un origen que se conecta a un mismo destino a intervalos casi regulares). |
| Informe | LLM vía API compatible con OpenAI (OpenRouter por defecto). Sin clave, o si el LLM falla, se arma un informe determinístico con las reglas, con la misma estructura. |
| Vista | Página con tablas y dos gráficos (Chart.js): protocolos y bytes por segundo, con los picos resaltados. |
| Descarga | Botones para bajar el informe en Markdown (para leerlo o pegarlo en un ticket) o el resultado completo en JSON. El servidor no guarda nada: la página ya trae los dos y el archivo se arma en el navegador. |
| API | `POST /api/analyze` devuelve todo en JSON. |
| Línea de comandos | `python -m app.cli` analiza una o varias capturas sin levantar la web: resumen en texto o JSON, y un código de salida que sirve para scripts. |

**Fuera de alcance:** captura en vivo, descifrado de tráfico y detección de malware real.

## Capturas de pantalla

Todas las capturas usan el `.pcap` sintético que genera [`scripts/generate_synthetic_pcap.py`](scripts/generate_synthetic_pcap.py): no hay tráfico real de nadie.

| Subida | Gráficos |
|---|---|
| ![Pantalla de subida](docs/screenshot-upload.png) | ![Gráficos de protocolos y tráfico](docs/screenshot-charts.png) |

El GIF del principio recorre la portada y el informe de ejemplo (botón "Ver ejemplo"). Ese informe es real: lo escribió `gemini-3.5-flash-lite` a través del endpoint de Google compatible con OpenAI y quedó guardado en el repo. Sin clave, el mismo bloque se arma con las reglas y lleva la etiqueta "Basado en reglas". El informe completo también está como [imagen fija](docs/screenshot-report.png).

## Arquitectura

<p align="center"><img src="docs/architecture.es.svg" alt="Diagrama de arquitectura: subida, parser, métricas, reglas de DNS y de TCP, resumen para el LLM e informe" width="620"></p>

Fuente editable del diagrama (Mermaid): [`docs/architecture.es.mmd`](docs/architecture.es.mmd).

El análisis corre en un *threadpool* para no bloquear el *event loop*. El archivo se borra **antes** de llamar al LLM, porque el informe solo usa el resumen.

## Instalación (Windows / PowerShell)

Requisitos: Python 3.11 o superior. No hace falta Wireshark ni Npcap: la app lee archivos, no captura tráfico.

```powershell
git clone https://github.com/piterramon33/pcap-ai-analyzer.git
```

```powershell
cd pcap-ai-analyzer
```

```powershell
py -3.13 -m venv .venv
```

Sirve cualquier Python 3.11 o superior (`py --list` muestra los instalados); el proyecto se probó con 3.13.

```powershell
.\.venv\Scripts\Activate.ps1
```

```powershell
python -m pip install -e ".[dev]"
```

```powershell
Copy-Item .env.example .env
```

Con una conexión lenta, pip puede responder "Could not find a version that satisfies the requirement" aunque el paquete exista: suele ser un timeout de red, no un problema del proyecto. Si te pasa, reintentá más tarde o, si tenés [uv](https://docs.astral.sh/uv/), instalá con `uv pip install -e ".[dev]"`.

Abrí `.env` y completá `LLM_API_KEY` con tu clave de [OpenRouter](https://openrouter.ai/keys). Es opcional: sin clave, la app funciona con el informe por reglas. Si PowerShell no deja activar el entorno, ejecutá primero `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.

**Con Gemini en vez de OpenRouter.** Si tenés una clave de [Google AI Studio](https://aistudio.google.com/apikey) (empieza con `AQ.` o `AIza`), poné en `.env`:

```
LLM_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai/
LLM_MODEL=gemini-3.5-flash-lite
```

Así se generó la captura del informe. Una clave de Google no sirve contra OpenRouter: devuelve `401 Missing Authentication header`.

### Configuración (`.env`)

| Variable | Por defecto | Para qué |
|---|---|---|
| `LLM_API_KEY` | vacío | Clave de la API. Vacío = informe por reglas. |
| `LLM_BASE_URL` | `https://openrouter.ai/api/v1` | Cualquier API compatible con OpenAI. |
| `LLM_MODEL` | `anthropic/claude-haiku-5.5` | Modelo a usar (ID de OpenRouter). |
| `LLM_TIMEOUT_SECONDS` | `60` | Tiempo máximo por llamada. |
| `LLM_MAX_TOKENS` | `1500` | Tope de tokens de la respuesta. Los modelos que razonan antes de contestar gastan parte de este tope en ese razonamiento: subilo si el informe llega cortado y cae a reglas. |
| `MAX_UPLOAD_MB` | `100` | Límite de subida. |
| `UPLOAD_DIR` | temporal del sistema | Carpeta para los archivos subidos mientras se analizan. |

## Uso

Generá una captura sintética para probar:

```powershell
python scripts/generate_synthetic_pcap.py --out samples/synthetic.pcap
```

Levantá el servidor:

```powershell
uvicorn app.main:app --reload
```

Abrí <http://127.0.0.1:8000>, subí `samples/synthetic.pcap` y vas a ver el informe. Arriba están los botones para descargarlo en Markdown o en JSON (`informe-<captura>.md` y `.json`). En el Markdown, los nombres que vienen de la captura van como código y el resto del texto se escapa, así un dominio armado a propósito no puede romper una tabla, meter HTML ni convertirse en un enlace web (lo comprobé con el renderizador de GitHub). Un texto con forma de correo sí puede quedar como enlace `mailto:`, porque GitHub lo enlaza aunque vaya escapado.

La misma información en JSON:

```powershell
curl.exe -F "file=@samples/synthetic.pcap" http://127.0.0.1:8000/api/analyze
```

El generador también produce `.pcapng` (`--format pcapng`) y archivos grandes para pruebas de rendimiento (`--target-mb 50`).

### Línea de comandos

El mismo análisis, sin servidor. Usa la clave del `.env` si la hay; con `--no-llm` arma el informe por reglas:

```powershell
python -m app.cli samples/synthetic.pcap --no-llm
```

Varias capturas a la vez (los comodines se expanden aunque PowerShell no lo haga), con el resultado completo en JSON guardado en un archivo. Con el LLM activado se hace una llamada por captura; para muchas, conviene `--no-llm`:

```powershell
python -m app.cli "capturas\*.pcap" --json --out resultados.json
```

Para usarlo en un script, `--fail-on media` hace que el comando termine con código 1 si alguna regla marca un hallazgo de severidad media o alta:

```powershell
python -m app.cli captura.pcapng --no-llm --fail-on media; $LASTEXITCODE
```

Códigos de salida: `0` todo bien, `1` hallazgos al nivel pedido con `--fail-on`, `2` algún archivo no se pudo leer (tiene prioridad sobre el 1). Los avisos de progreso y los errores van a la salida de error, así que `--json` deja un JSON limpio. Con un solo archivo sin comodines, el JSON es un objeto; con comodines o varios archivos, siempre una lista. `--out` escribe en UTF-8; el JSON por pantalla va en ASCII (los acentos como `\u00e1`), para que siga siendo válido aunque PowerShell lo redirija con `>`. A diferencia de la web, los archivos no se borran: son tuyos. `--max-packets` cambia el tope de paquetes por archivo (3.000.000 por defecto).

## Modo demo y Docker

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/piterramon33/pcap-ai-analyzer)

El botón crea el servicio en el plan gratuito de Render con `render.yaml`; Render pide `LLM_API_KEY` al crearlo (podés dejarla vacía para usar solo el informe por reglas).

Para publicar la app abierta a cualquiera hay un modo con límites, apagado por defecto (`DEMO_MODE=true` lo activa):

| Límite | Variable | Por defecto |
|---|---|---|
| Informes con IA por día, entre todos los visitantes. Al agotarse se usa el informe por reglas. | `DEMO_DAILY_LLM_REPORTS` | 40 |
| Análisis por hora y por IP (responde 429 antes de leer el archivo) | `DEMO_ANALYSES_PER_HOUR` | 10 |
| Tamaño de subida (MB) | `DEMO_MAX_UPLOAD_MB` | 5 |
| Paquetes por análisis | `DEMO_MAX_PACKETS` | 200.000 |
| Proxies de confianza que agregan `X-Forwarded-For` (0 = se ignora) | `DEMO_TRUSTED_PROXY_HOPS` | 0 |

Además procesa un análisis a la vez, oculta `/docs` y solo llama al LLM si el visitante marca la opción, porque el resumen lleva IP y dominios. El botón **Ver ejemplo** (`/ejemplo`) analiza la captura sintética y muestra un informe real del modelo guardado en el repo, así que no gasta la clave.

Los contadores viven en memoria: se reinician con el proceso y requieren un solo worker. Por eso conviene usar para la demo una clave propia, con cuota limitada en el panel del proveedor.

```powershell
docker build -t pcap-ai-analyzer .
```

```powershell
docker run --rm -p 8000:8000 -e DEMO_MODE=true pcap-ai-analyzer
```

La imagen corre sin root y no incluye el `.env`: la clave se pasa como variable de entorno. El CI la construye y la prueba con 512 MB de memoria.

## Cómo se calculan las métricas

Todo se calcula en **una sola pasada** sobre el archivo, sin cargarlo en memoria.

| Métrica | Definición |
|---|---|
| Bytes | Longitud del paquete en el cable (`orig_len`), no la capturada. Un *snaplen* corto no achica el tráfico. |
| Duración | Último timestamp menos el primero. Se usan mínimo y máximo, por si la captura viene desordenada. |
| Distribución por protocolo | Protocolo de transporte (TCP, UDP, ICMP, ICMPv6, ...) o ARP; lo que no es IP ni ARP figura como "Otro". |
| Top 10 IP por bytes | Cada paquete suma a la IP de origen (enviados) y a la de destino (recibidos). El ranking usa el total. |
| Top 10 conexiones | Protocolo + los dos extremos (IP, puerto), sin importar el sentido: ida y vuelta son una sola conexión. El "origen" es quien mandó el primer paquete visto. ICMP se agrupa por par de IP. |
| Top consultas DNS | Consultas (no respuestas) por nombre, en minúsculas y sin el punto final. Se leen de UDP/TCP puerto 53. |
| Sitios por TLS (SNI) | Nombre de servidor (*Server Name Indication*) de cada ClientHello de TLS sobre TCP, en cualquier puerto. Viaja sin cifrar en el primer mensaje de la conexión, así que se lee sin descifrar nada. Se cuentan conexiones y clientes distintos por nombre. |
| Picos por segundo | Segundos con más bytes que el promedio, ordenados. El promedio incluye los segundos sin tráfico. El gráfico agrupa en bloques si la captura dura más de 600 s. |

Linktypes soportados: Ethernet (con VLAN 802.1Q/QinQ), Raw IP, Linux cooked (SLL y SLL2) y loopback BSD. IPv4 e IPv6, con salto de cabeceras de extensión. Los fragmentos que no son el primero no tienen puertos.

## Reglas de DNS

Los umbrales son constantes con nombre en [`app/dns_rules.py`](app/dns_rules.py). Cada hallazgo incluye la evidencia concreta: nombres, conteos, clientes y ventana de tiempo.

| Regla | Se dispara si... | Severidad | Por qué importa |
|---|---|---|---|
| Dominios muy largos | El nombre tiene ≥ 60 caracteres o alguna etiqueta ≥ 40. Se agrupa por dominio base. | `media` si hay ≥ 3 nombres largos distintos bajo el mismo dominio base; si no, `baja`. | Los túneles DNS suelen codificar datos dentro del subdominio. |
| Alta tasa de NXDOMAIN | Un cliente tiene ≥ 10 respuestas DNS y ≥ 30 % son NXDOMAIN. | `media` desde 60 %; si no, `baja`. | Puede ser una configuración rota o software que prueba dominios generados (DGA). |
| Ráfaga a un mismo dominio | ≥ 20 consultas al mismo dominio base dentro de 10 s (ventana deslizante). | `alta` si ≥ 90 % de esas consultas son a subdominios distintos; si no, `media`. | Muchos subdominios únicos en poco tiempo es compatible con un túnel; muchas consultas al mismo nombre suelen ser un servicio legítimo muy activo. |

El "dominio base" sale de la [Public Suffix List](https://publicsuffix.org/), con la copia que trae el paquete `publicsuffixlist` (no usa la red): `www.example.com` → `example.com`, `mail.empresa.com.ar` → `empresa.com.ar`. Incluye la sección privada de la lista, así que cada usuario de un servicio compartido cuenta aparte (`x.user1.github.io` → `user1.github.io`) y no se suman todos en una falsa ráfaga a `github.io`.

## Reglas de TCP

Los umbrales son constantes con nombre en [`app/scan_rules.py`](app/scan_rules.py).

| Regla | Se dispara si... | Severidad | Por qué importa |
|---|---|---|---|
| Posible escaneo de puertos | Un origen manda SYN (sin ACK) a ≥ 25 puertos TCP distintos de un mismo destino dentro de 60 s (ventana deslizante). | `alta` desde 100 puertos; si no, `media`. | Es el patrón de un escaneo, pero también lo producen el monitoreo o un escáner de vulnerabilidades autorizado. |
| Conexiones periódicas | Un origen abre ≥ 8 conexiones TCP nuevas a un mismo destino y puerto, y ≥ 80 % de los intervalos entre ellas están a ±20 % de la mediana, que tiene que ser de 2 s o más. | `media` desde 20 conexiones; si no, `baja`. | Un programa que se reporta solo a un servidor deja este patrón, pero también los chequeos de actualizaciones, el monitoreo o un cliente de correo que consulta cada tantos minutos. |

La evidencia dice cuántos puertos contestaron con SYN-ACK y cuáles. Que casi ninguno conteste puede significar que están cerrados o que la captura no registró las respuestas. Muchas conexiones al mismo puerto (un navegador abriendo varias al 443) no cuentan, porque se mira la cantidad de puertos distintos. Para que una inundación de SYN no agote la memoria, se siguen como máximo 200.000 combinaciones de origen, destino y puerto; si se llega al tope, la página lo avisa.

Para las conexiones periódicas, una conexión nueva es un SYN sin ACK; un SYN repetido con el mismo puerto de origen es una retransmisión y no cuenta. Comparar contra la mediana con una tolerancia deja pasar la variación al azar que suelen agregar estos programas y alguna conexión perdida. La evidencia trae la mediana, el intervalo más corto y el más largo, y cuántos intervalos son regulares. En una captura corta solo se ven los patrones rápidos: algo que se conecta cada cinco minutos necesita unos 40 minutos de captura para juntar 8 conexiones.

## Informe con LLM

1. **Solo un resumen agregado.** [`build_llm_summary`](app/llm_report.py) arma un JSON con conteos, rankings, picos, los nombres de servidor TLS más vistos y los hallazgos de las reglas. No incluye paquetes, payloads ni la serie temporal completa (unos pocos KB).
2. **Datos no confiables.** Los nombres de dominio, en DNS y en el SNI de TLS, los controla quien genera el tráfico. Se eliminan los caracteres no imprimibles, se truncan a 100 caracteres y el prompt aclara que lo que está entre `<datos>` es dato, no instrucciones.
3. **Lenguaje prudente.** El prompt de sistema exige "posible", "compatible con" y "requiere verificación", y prohíbe afirmar que hay malware, una intrusión o un equipo comprometido.
4. **Respuesta estructurada.** Se pide JSON con `resumen`, `hallazgos` (título, severidad, evidencia, próximo paso) y `limitaciones`. La respuesta se valida, se normaliza la severidad y se truncan los campos.
5. **Control posterior.** Si el texto contiene afirmaciones categóricas sin palabras de cautela ("está infectado", "hay malware"), la página muestra una advertencia.
6. **Respaldo.** Sin clave, o ante cualquier error (timeout, respuesta sin JSON), se muestra el informe basado en reglas y se explica por qué.

En la página, todo texto que viene del archivo o del modelo pasa por el autoescape de Jinja2.

## Por qué Scapy (y no pyshark)

El brief pedía elegir entre Scapy y pyshark para archivos de unos 50 MB. Elegí **Scapy, pero sin disecar cada paquete**:

- **pyshark** es un wrapper de `tshark`: necesita Wireshark instalado, lanza un subproceso y le pide a tshark cada paquete ya disecado. Para quien clone el repo en Windows es una dependencia externa pesada. Además, en la medición de abajo fue cientos de veces más lento que el pipeline del proyecto.
- **Scapy** es Python puro, se instala con `pip` y es la misma librería que genera las capturas de los tests. Pero su disección completa (`PcapReader`, o `rdpcap`, que además carga todo en memoria) es lenta, porque construye un objeto `Packet` con todas sus capas por cada paquete.
- **La estrategia del proyecto:** `RawPcapReader` de Scapy lee el contenedor (pcap/pcapng, endianness, resolución de timestamps, linktype por interfaz) y devuelve bytes de a un paquete. Las cabeceras fijas (Ethernet, VLAN, IPv4/IPv6, TCP/UDP) y la cabecera y pregunta DNS se decodifican con `struct`. Si el nombre DNS usa compresión (raro en la pregunta), se delega en el disector DNS de Scapy. Un test compara ambos parsers mensaje por mensaje.

Medición sobre una captura sintética de 50 MB ([`scripts/benchmark_parser.py`](scripts/benchmark_parser.py)):

| Captura de 50 MB | Estrategia | Paquetes | Tiempo | Paquetes/s | Pico de memoria Python |
|---|---|---:|---:|---:|---:|
| Mixta (TCP/UDP variado) | **Pipeline del proyecto** | 63.514 | **0,4 a 1,0 s** | 60.000 a 155.000 | < 2 MB |
| Mixta | Scapy `PcapReader`, disección completa | 63.514 | 15,9 s | 4.000 | 2 MB |
| Mixta | Scapy `rdpcap` | 63.514 | 14,3 s | 4.400 | 465 MB |
| Casi todo DNS (resolver) | **Pipeline del proyecto** | 451.599 | **5,1 s** | 88.000 | 96 MB |

Entorno: Windows 11, Python 3.13, Scapy 2.8, en una máquina con otras tareas corriendo al mismo tiempo. Los tiempos variaron hasta el doble entre corridas, por eso el pipeline figura como rango de tres corridas. Con la captura mixta, el pipeline es entre 15 y 40 veces más rápido que la disección completa y su memoria no crece con el archivo. En la captura de resolver, la memoria sube porque las reglas de DNS guardan un evento liviano por mensaje DNS.

**pyshark**, medido aparte sobre una captura mixta de **5 MB** (tshark 5.0.1, pyshark 0.6, `FileCapture` en su modo por defecto):

| Captura de 5 MB, misma corrida | Paquetes | Tiempo | Paquetes/s |
|---|---:|---:|---:|
| Pipeline del proyecto | 6.359 | 0,3 s | 24.000 |
| pyshark | 6.359 | 112 s | 57 |

En esa corrida, pyshark fue unas 400 veces más lento. Lo medí con 5 MB y no con 50 porque, a ese ritmo, los 50 MB tardan entre 20 y 45 minutos: en otra corrida pyshark dio 23 paquetes por segundo. La memoria de pyshark no figura porque `tracemalloc` solo ve la de Python, y el trabajo pesado lo hace el proceso `tshark`.

Ninguno de estos tiempos incluye la carga de la Public Suffix List que usan las reglas de DNS: se hace una sola vez por proceso (la app la precarga al arrancar) y el script la mide y la muestra aparte.

Las tablas se midieron antes de agregar el SNI de TLS y las reglas de TCP, que suman trabajo en cada paquete TCP, y antes de que el escenario sintético pasara de 486 a 627 paquetes. Si se vuelve a correr, los conteos de paquetes no van a coincidir exactamente y los tiempos pueden subir algo; no se volvieron a medir porque esta máquina no da tiempos estables.

Para reproducirlas:

```powershell
python scripts/benchmark_parser.py --mb 50
```

```powershell
python scripts/benchmark_parser.py --mb 5 --with-pyshark
```

pyshark solo se mide si se pide con `--with-pyshark` y además están instalados `pyshark` y `tshark` (Wireshark). Esa opción compara pyshark solo contra el pipeline del proyecto, sin las variantes de Scapy. El primer comando nunca incluye pyshark, así que no se vuelve una corrida de media hora por tener Wireshark instalado.

## Tests

```powershell
python -m pytest
```

Los tests generan sus propias capturas con el script sintético (escenario determinístico de 627 paquetes en 60 s) y comparan contra valores esperados calculados a mano. Cubren:

- **Métricas:** conteos, duración, protocolos, top IP, top conexiones, DNS, picos, pcap y pcapng con resultados idénticos, captura vacía y timestamps desordenados.
- **Reglas de DNS:** un caso positivo y uno negativo por regla, los bordes de cada umbral y el dominio base.
- **Reglas de TCP:** para el escaneo, el del escenario, el borde del umbral, la ventana de tiempo, muchas conexiones al mismo puerto, pocos servicios que contestan y el tope de memoria. Para las conexiones periódicas, las del escenario, el borde del umbral, una conexión perdida, conexiones irregulares, ráfagas rápidas, retransmisiones y la severidad.
- **Parser:** VLAN, Raw IP, Linux SLL, fragmentos, paquetes truncados, DNS malformado o comprimido, igualdad con el disector DNS de Scapy, SNI de TLS (con y sin nombre, ClientHello cortado en cada byte, en cualquier puerto) y archivos no válidos. Aparte de los tests, verifiqué a mano con `tshark` (`tls.handshake.extensions_server_name`) que los SNI del escenario son los mismos que lee el parser y que no hay paquetes malformados.
- **Robustez:** timestamps absurdos (0 o fuera de rango) sin cuelgues ni errores.
- **Subida:** límite de tamaño (middleware y copia), extensión, firma, archivo vacío, captura corrupta y borrado del archivo en todos los casos, incluido un fallo inesperado.
- **Informe:** qué se envía al modelo, limpieza de dominios y de nombres SNI, prompt, respuesta en bloque de código, errores, advertencia por afirmaciones categóricas e informe por reglas.
- **Web:** páginas, gráficos y escape de texto controlado por el usuario.
- **Descarga:** todas las secciones del Markdown, el informe del LLM, que cada fila de tabla conserve sus columnas, que un nombre con HTML, enlaces, direcciones web, barras o caracteres de control no se cuele, capturas sin puertos, vacías o parciales, el nombre del archivo y que la página traiga el mismo JSON que la API. Los botones los probé en el navegador.
- **Línea de comandos:** salida en texto y en JSON, uno o varios archivos, comodines, `--fail-on` con y sin hallazgos, archivos inexistentes o inválidos, `--no-llm` con clave cargada, `--out` en UTF-8, JSON en ASCII por pantalla, la forma del JSON con comodines, el informe de un LLM, tope de paquetes y que ningún carácter de control llegue a la terminal.

El LLM se reemplaza por un cliente falso: ningún test sale a la red, y una fixture hace fallar cualquier intento de crear un cliente real.

## Estructura del proyecto

```
pcap-ai-analyzer/
├── app/
│   ├── main.py            # FastAPI: rutas HTML y API, filtros de presentación
│   ├── cli.py             # modo línea de comandos (python -m app.cli)
│   ├── export.py          # informe descargable en Markdown
│   ├── config.py          # configuración desde .env
│   ├── uploads.py         # middleware de tamaño, validación y copia de la subida
│   ├── parser.py          # lectura en streaming (Scapy RawPcapReader + struct)
│   ├── metrics.py         # métricas en una pasada
│   ├── dns_rules.py       # 3 reglas de DNS con umbrales con nombre
│   ├── scan_rules.py      # reglas de TCP: escaneo de puertos y conexiones periódicas
│   ├── analysis.py        # orquesta parser -> métricas -> reglas
│   ├── demo.py            # límites del modo demo
│   ├── example.py         # análisis de ejemplo (/ejemplo)
│   ├── llm_report.py      # resumen JSON, prompt, validación e informe por reglas
│   ├── templates/         # base, index, report (Jinja2)
│   └── static/            # CSS, charts.js, download.js y Chart.js 4.4.1 (MIT) incluido
├── scripts/
│   ├── generate_synthetic_pcap.py
│   └── benchmark_parser.py
├── tests/
├── docs/                  # capturas de pantalla y diagrama (SVG + fuente Mermaid)
├── Dockerfile
├── .env.example
└── pyproject.toml
```

## Limitaciones

- **No detecta malware.** Las reglas marcan patrones *compatibles con* túneles DNS, DGA, un escaneo de puertos o un programa que se reporta solo, que también aparecen en servicios legítimos (CDN, antivirus, telemetría). Cada hallazgo es una hipótesis a verificar.
- **El LLM puede equivocarse.** Aunque se le pide prudencia y se controla la respuesta, puede malinterpretar el resumen. El control de afirmaciones categóricas es una lista de patrones, no una garantía.
- **IP y dominios salen hacia el proveedor del LLM.** El resumen no lleva paquetes, pero sí direcciones IP y nombres de dominio. Si la captura es sensible, dejá `LLM_API_KEY` vacía o usá un endpoint propio compatible con OpenAI (`LLM_BASE_URL`).
- **Sin contenido cifrado.** No hay descifrado de TLS ni inspección de payloads. Los protocolos se clasifican por cabecera, no por aplicación.
- **SNI solo en el primer segmento.** Si el ClientHello llega partido en varios segmentos TCP (pasa con navegadores que mandan claves poscuánticas) y el nombre queda en el segundo, no se ve. Tampoco se ve si el SNI va cifrado (ECH). QUIC (HTTP/3 sobre UDP) tampoco se analiza.
- **Escaneo solo vertical y sobre TCP.** La regla mira un origen contra un destino. No marca un barrido de un mismo puerto en muchas máquinas, escaneos UDP ni escaneos más lentos que la ventana de 60 s.
- **Conexiones periódicas solo por TCP.** Se cuentan conexiones nuevas: si un programa reutiliza la misma conexión, o se reporta por UDP, DNS o QUIC, no se ve. Tampoco distingue destinos conocidos de desconocidos; eso queda para la verificación.
- **DNS solo en puerto 53.** No se analizan DoH, DoT ni mDNS. En DNS sobre TCP solo se lee el primer mensaje de cada segmento.
- **Lista de sufijos con fecha.** La Public Suffix List es la que viene con la versión instalada de `publicsuffixlist`; para actualizarla hay que actualizar el paquete. Los TLD reservados que no figuran en la lista (`.example`, `.test`) se tratan como sufijos de un nivel.
- **Umbrales fijos.** Los valores de las reglas son razonables para una captura típica, pero no se adaptan al tráfico habitual de cada red.
- **Memoria con mucho DNS.** Las reglas guardan un evento por mensaje DNS (unos 200 bytes cada uno): una captura de 50 MB casi toda DNS usa unos 100 MB.
- **Análisis sincrónico.** Cada subida se procesa en la misma petición. Con capturas mucho más grandes que el límite haría falta una cola de trabajos. Hay un tope de 3 millones de paquetes por análisis; si se alcanza, el resultado se marca como parcial.
- **Sin autenticación.** Para exponerla a internet, usá el [modo demo](#modo-demo-y-docker) o un proxy con autenticación.

## Licencia

[MIT](LICENSE). Chart.js 4.4.1 se distribuye en `app/static/vendor/` bajo su propia licencia MIT, cuyo aviso está en la cabecera del archivo.
