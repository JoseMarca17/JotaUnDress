<div align="center">

```text
     ██╗ ██████╗ ████████╗ █████╗ ██╗   ██╗███╗   ██╗██████╗ ██████╗ ███████╗███████╗███████╗
     ██║██╔═══██╗╚══██╔══╝██╔══██╗██║   ██║████╗  ██║██╔══██╗██╔══██╗██╔════╝██╔════╝██╔════╝
     ██║██║   ██║   ██║   ███████║██║   ██║██╔██╗ ██║██║  ██║██████╔╝█████╗  ███████╗███████╗
██   ██║██║   ██║   ██║   ██╔══██║██║   ██║██║╚██╗██║██║  ██║██╔══██╗██╔══╝  ╚════██║╚════██║
╚█████╔╝╚██████╔╝   ██║   ██║  ██║╚██████╔╝██║ ╚████║██████╔╝██║  ██║███████╗███████║███████║
 ╚════╝  ╚═════╝    ╚═╝   ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝╚═════╝ ╚═╝  ╚═╝╚══════╝╚══════╝╚══════╝
```

### Motor modular de forense y esteganografía para CTFs

*Desnuda cualquier archivo hasta los huesos — triage instantáneo en terminal + laboratorio visual gótico.*

[![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Version](https://img.shields.io/badge/Version-0.1.0-E11D48?style=for-the-badge)](./pyproject.toml)
[![CLI](https://img.shields.io/badge/CLI-Typer%20%2B%20Rich-881337?style=for-the-badge)](https://typer.tiangolo.com/)
[![GUI](https://img.shields.io/badge/Visual%20Lab-PySide6%20%2B%20NumPy-52525B?style=for-the-badge)](./src/jud/ui/viewer.py)
[![Tests](https://img.shields.io/badge/Tests-25%20passing-10B981?style=for-the-badge&logo=pytest&logoColor=white)](./tests)

</div>

---

## † ¿Qué es `jud`?

En un CTF casi siempre pasa lo mismo: te dan un `.png` que resulta ser un `.zip`, un `.pdf` que esconde texto invisible dentro de un stream comprimido, o un `.wav` con una flag dibujada en el espectrograma. Terminas saltando entre cinco páginas web, diez comandos sueltos y mil falsos positivos.

**JotaUndress (`jud`)** nace para resolver eso desde un solo lugar, con estética oscura gótica (carmesí `#e11d48`, vino `#881337`, ceniza `#52525b` y plata hueso `#e4e4e7`) y arquitectura modular limpia:

* **No confía en la extensión:** detecta el tipo real por **magic bytes** y te avisa en rojo si hay `MISMATCH` (ej. un `ZIP` disfrazado de `PNG`).
* **Flujo en 2 fases:** primero te entrega un **triage rápido** (`jud reto.png`) con entropía por bloques, sparkline ASCII, hallazgos priorizados y próximos pasos recomendados — sin quemar tiempo en escaneos pesados.
* **4 familias cubiertas:** imágenes (`PNG`, `JPEG`, `BMP`, `GIF`, `WEBP`, `TIFF`), audio (`WAV`, `MP3`, `FLAC`, `OGG`), documentos (`PDF`, `DOCX`, `XLSX`, `PPTX`) y archivos comprimidos (`ZIP`, `RAR`, `7Z`, `TAR`).
* **Laboratorio visual propio (ventana única):** visor interactivo `PySide6` + `NumPy` estilo *StegOnline++* con zoom/pan, inspector `RGBA/#HEX` en vivo, caché lazy en RAM y guardado directo en `./jud_out/`.
* **Flags primero, REPL cuando quieras:** usa subcomandos rápidos para scripts o entra al modo interactivo (`jud -i`) con *slash commands* para seguir escarbando sin reescribir rutas.

---

## Instalación

```bash
git clone https://github.com/JoseMarca17/JotaUnDress.git
cd JotaUnDress

python3 -m venv .venv
source .venv/bin/activate      # Linux / macOS
# .venv\Scripts\activate       # Windows

# Solo motor CLI + tests (ligero)
pip install -e ".[dev]"

# Con Visual Lab (PySide6 + NumPy + Pillow)
pip install -e ".[dev,gui]"

# Todo incluido (GUI + espectrograma de audio)
pip install -e ".[dev,gui,audio]"
```

> [!TIP]
> Si no instalas `[gui]` ni `[audio]`, `jud` sigue funcionando perfectamente en terminal para triage, strings, carving, ZIP, PDF, Office, LSB y detección DTMF.

---

## Flujo de trabajo en 2 Fases

### Fase 1: Triage instantáneo
```bash
jud reto.png
```
1. **Validación de identidad:** compara los primeros bytes reales contra la extensión y alerta sobre `MISMATCH` o posibles *polyglots*.
2. **Entropía global y por bloques:** genera un *sparkline* ASCII y señala tramos sospechosos (`>= 7.7`) donde suele haber datos comprimidos o cifrados.
3. **Chequeo estructural y de cola (*tail*):** revisa bytes tras `IEND`, `FF D9`, `%%EOF` o el tamaño declarado de `WAV`/`BMP`, además de firmas embebidas validadas.
4. **Tabla de hallazgos + Siguientes pasos:** salida clara y filtrada con `Rich` (o JSON limpio con `--json`).

### Fase 2: Profundidad e interacción
Cuando el triage te da una pista, bajas un nivel con subcomandos puntuales, el **REPL interactivo** o la ventana **Visual Lab**.

---

## Modo interactivo (REPL)

Cuando no quieres ir lanzando comandos uno por uno, abre la sesión interactiva:

```bash
jud -i                  # REPL vacío (pega o arrastra rutas)
jud reto.png -i         # Carga el archivo y te deja dentro del REPL
jud repl [reto.png]     # Subcomando explícito
```

* Si **pegas una ruta directamente** (sin `/`), `jud` la carga como archivo activo y ejecuta el triage al instante.
* Luego puedes lanzar **slash commands** sobre ese archivo sin repetir su nombre:

| Slash command | Qué hace |
| :--- | :--- |
| `<ruta>` · `/open <ruta>` | Carga un archivo y corre el triage Fase 1 |
| `/triage` | Re-ejecuta el triage sobre el archivo activo |
| `/strings` | Escanea flags, URLs, Base64, hex y caracteres *zero-width* |
| `/carve` | Extrae cola (*tail*) y firmas embebidas validadas en `./jud_out/` |
| `/viewer` | Abre la ventana única **Visual Lab** (`PySide6`) |
| `/repair-zip` | Repara bits de *pseudo-encryption* en el ZIP activo |
| `/tools` | Muestra qué herramientas externas están disponibles en `PATH` |
| `/clear` · `/help` · `/quit` | Limpia el objetivo, muestra ayuda o sale |

---

## Referencia rápida de comandos

| Comando | Descripción | Ejemplo |
| :--- | :--- | :--- |
| `jud <archivo>` | Triage Fase 1 rápido (acepta `--json`, `--no-banner`, `--no-anim`) | `jud flag.png --json` |
| `jud strings <archivo>` | Busca ASCII, UTF-16LE, flags, URLs, Base64, hex y *zero-width* | `jud strings dump.bin` |
| `jud carve <archivo>` | Extrae datos ocultos tras `tail` o firmas embebidas a `./jud_out/` | `jud carve reto.png -o salida` |
| `jud viewer <archivo>` | Abre el **Visual Lab** gótico (requiere `[gui]`) | `jud viewer oculto.png` |
| `jud repair-zip <archivo>` | Genera una copia del ZIP sin flags falsos de cifrado | `jud repair-zip fake_enc.zip` |
| `jud tools` | Comprueba disponibilidad de `zsteg`, `steghide`, `stegseek` y `exiftool` | `jud tools` |
| `jud repl [archivo]` | Inicia el modo interactivo | `jud repl reto.png` |
| `jud version` | Muestra la versión actual | `jud version` |

---

## ¿Qué analiza cada familia?

| Familia | Formatos | Qué revisa `jud` |
| :--- | :--- | :--- |
| **Imágenes** | `PNG`, `JPEG`, `BMP`, `GIF`, `WEBP`, `TIFF` | Chunks PNG, CRC de `IHDR` + *bruteforce* de dimensiones (`width`/`height`), `tEXt`/`zTXt`, bytes tras `IEND`; markers JPEG (`APP*`, `COM`) y cola `FF D9`; huecos de header y tamaño extra en `BMP`; frames y *delays* en `GIF`; extractor **LSB/MSB** + score estadístico `PoV` (chi-square). |
| **Audio** | `WAV`, `MP3`, `FLAC`, `OGG` | Tamaño RIFF real vs bytes extra en `WAV`, extracción **LSB** sobre samples PCM (8/16-bit), detector de tonos **DTMF** (algoritmo Goertzel) y generación de espectrograma logarítmico en `./jud_out/` (`[audio]`). |
| **Documentos** | `PDF`, `DOCX`, `XLSX`, `PPTX` | En **PDF:** múltiples `%%EOF` (*incremental updates*), `/EmbeddedFile`, `/JS`, `/JavaScript`, `/OpenAction`, `/Annots`, streams `FlateDecode` y texto invisible (`3 Tr`, `1 1 1 rg`). En **Office:** apertura como ZIP para detectar `media/`, `embeddings/`, `comments.xml` y hojas ocultas (`hidden` / `veryHidden`). |
| **Comprimidos / Otros** | `ZIP`, `RAR`, `7Z`, `TAR`, `TXT`/Binarios | En **ZIP:** detección y **reparación** de *pseudo-encryption*, ZipCrypto vs AES (`0x9901`), comentarios y guard contra *zip bombs*. En **cualquier archivo:** entropía por bloques, *strings* filtrados, *zero-width* Unicode y *carving* validado. |

---

## Visual Lab (StegOnline++ en una sola ventana)

Una interfaz oscura con marcos redondeados, pensada para no depender del navegador durante un CTF:

* **Categorías de filtros:** *Bit Planes* (`R0..A7`), *Combined* (`RGB0..RGB7`), *Channels & Logic* (`Full R/G/B/A`, `Invert`, `R XOR G`, `R XOR B`, `G XOR B`, `abs(R-G)`) y *Enhance* (`Contrast Stretch`, `Alpha Boost`, `Palette Shuffle`).
* **Atajos:** `←` / `→` para cambiar de filtro, rueda del ratón para zoom, `R` para mezclar la paleta y `S` para guardar la vista actual en `./jud_out/`.
* **Drag & Drop:** arrastra otra imagen encima de la ventana para recargarla al vuelo.
* **Barra inferior:** coordenadas `(x, y)`, valores `RGBA`, código `#HEX` y nivel de zoom en vivo.

---

## Arquitectura

```text
jotaundress/
├── pyproject.toml              # Empaquetado hatchling + extras [gui], [audio], [dev]
├── .gitignore                  # Ignora .venv, cachés y jud_out/
├── src/jud/
│   ├── cli.py                  # Typer CLI + subcomandos + entrada al REPL
│   ├── models.py               # Modelos unificados (Finding, AnalysisReport, EntropyProfile)
│   ├── core/
│   │   ├── detector.py         # Magic bytes reales, mismatch, polyglots y entropía por bloques
│   │   ├── engine.py           # Orquestador Fase 1
│   │   ├── strings_scan.py     # ASCII, UTF-16LE, flags, URLs, Base64, hex y zero-width
│   │   ├── carver.py           # Detección de tail + carving validado con dedup SHA-256
│   │   ├── filters.py          # Motor NumPy de filtros con caché en RAM
│   │   ├── lsb.py              # Extractor LSB/MSB + score PoV (chi-square)
│   │   ├── runners.py          # Wrappers seguros (zsteg, steghide, stegseek, exiftool)
│   │   └── analyzers/
│   │       ├── image.py        # PNG, JPEG, BMP, GIF
│   │       ├── audio.py        # WAV tail/LSB, DTMF Goertzel y espectrograma
│   │       ├── document.py     # PDF y OOXML (DOCX/XLSX/PPTX)
│   │       └── archive.py      # ZIP pseudo-encryption + auto-reparación, AES/ZipCrypto
│   ├── ui/
│   │   ├── theme.py            # Paleta gótica compartida (Rich + QSS para PySide6)
│   │   ├── tables.py           # Tablas Rich y sparkline ASCII de entropía
│   │   ├── repl.py             # Modo interactivo con slash commands y archivo activo
│   │   └── viewer.py           # Ventana única Visual Lab (PySide6)
│   └── utils/
│       ├── banner.py           # Banner animado gótico-hacker (sin deps, respeta NO_COLOR)
│       └── io.py               # Lectura segura, SHA-256 y manejo de ./jud_out/
└── tests/                      # 25 tests con pytest
```

---

## Tests

```bash
pytest -v
```

```text
25 passed in 0.20s
```

<div align="center">

Hecho para desnudar archivos de CTF sin perder tiempo — **by j0t4x17**.

</div>
