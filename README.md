<div align="center">

# 🛡️ BlueShieldAA

### La consola de seguridad para tu Windows de todos los días

Sabe qué fallos se están explotando **hoy** en el mundo y te dice si afectan a **tu versión exacta** de cada programa.<br>
Actualiza, vigila la red, frena el ransomware y limpia el disco. Todo en local, sin cuentas y sin claves.

![Versión](https://img.shields.io/badge/versión-5.5.0-2f7de1)
![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011-0078d4)
![Go](https://img.shields.io/badge/hecho%20con-Go%20%2B%20WebView2-00add8)
![Licencia](https://img.shields.io/badge/licencia-MIT-green)
![Estado](https://img.shields.io/badge/estado-beta-orange)

[**Descargar**](../../releases) · [Novedades](#-novedades-de-la-45) · [Capturas](#-capturas) · [Privacidad](#-privacidad) · [Compilar](#-cómo-está-hecho)

![Amenazas en vivo](docs/capturas/11-amenazas-en-vivo.png)

</div>

> ⚠️ **Beta y todavía sin firma digital.** Windows SmartScreen o tu antivirus pueden avisar al descargarlo o al ejecutarlo. El código completo está aquí para que lo revises y lo compiles tú mismo.

---

## ✨ Novedades de la 4.5

### 🎯 Amenazas en vivo
Los atacantes tardan horas en aprovechar un fallo nuevo; tú no deberías tardar semanas en enterarte.

- **Descarga el catálogo de fallos que se están explotando ahora mismo** (CISA KEV, más de 1.800) al abrir el programa y cada 6 horas.
- **Lo cruza con la versión exacta de cada programa instalado** usando la ficha oficial de cada CVE: *«tienes WinRAR 6.22, se corrige en la 6.23 → te afecta»*. Y con **Windows**, según la fecha de tu último parche.
- **Gráfica de 26 semanas**, aviso rojo con lo confirmado y un botón para **actualizar en un clic**.
- **Probabilidad de ataque** (EPSS) y marca de los fallos **usados en ransomware**.
- **Todo en español**: títulos y resúmenes traducidos dentro del propio programa, con el original en inglés a un clic.
- No confunde programas: *ChromeOS no es Chrome, FortiOS no es FortiClient, Python Launcher no es Python*.

### 🔄 Actualizador que no se rinde
Si el comando normal falla, prueba **todas las vías, una tras otra**, y te dice en cuál está:

1. Instalar la versión nueva encima de la actual
2. Microsoft Store
3. El actualizador oficial del fabricante (Chrome, Edge, Brave, Adobe…)
4. El instalador oficial a la vista
5. Abrir el programa para que se actualice desde dentro
6. Su web oficial, como último recurso

Identifica cada programa **por su carpeta de instalación** y no por el parecido del nombre. Solo te pide cerrar algo si de verdad tiene una ventana abierta, y si un servicio lo bloquea lo para y lo vuelve a arrancar él solo.

### 🧹 Sin PowerShell
Ningún análisis ni corrección lanza PowerShell: todo usa las APIs de Windows (WMI, COM, Visor de eventos, registro, NetAPI). El programa es más rápido y deja de parecer sospechoso a los antivirus.

### 🏠 Inicio rediseñado
Anillo con la puntuación, el estado del equipo en una frase, la evolución en una gráfica, cuatro indicadores y una actividad reciente sin ruido.

![Inicio](docs/capturas/01-inicio-oscuro.png)

---

## 🧰 Qué hace

| | Apartado | Qué hace |
|---|---|---|
| 🎯 | **Amenazas en vivo** | Fallos explotados en el mundo frente a tu versión exacta de cada programa y de Windows. |
| ⬇️ | **Actualizaciones** | Programas (winget) y parches de Windows, con punto de restauración antes, comprobación de la versión después y seis vías de reserva. |
| 🛡️ | **Ajustes de seguridad** | Cortafuegos, Defender, SMBv1, UAC, BitLocker, Secure Boot… Corrige lo que esté mal con un clic. |
| 🧨 | **Anti-ransomware** | Documentos trampa, detección de cifrado masivo y bloqueo de las órdenes típicas del ransomware. El **modo contención** detiene al culpable, corta la red y deja el equipo aislado hasta que lo liberas. Empieza en simulacro (solo avisa). Reduce los daños, no los evita del todo: haz copias de seguridad. |
| 🔬 | **Analizar archivo** | Lo examina por dentro sin abrirlo, consulta bases de malware gratuitas y pide la segunda opinión de Defender. Reconoce los archivos de configuración (VPN, `.conf`, `.ini`…) para no dar falsas alarmas. Opcionalmente lo abre en **Windows Sandbox** sin red. |
| 📡 | **Tráfico en vivo** | Qué programa se conecta, a qué web, empresa y país, para qué servicio, y lo sospechoso destacado. |
| ⚙️ | **Procesos** | Árbol con firma digital, uso de red y CPU, y avisos de lo que no encaja. |
| 👤 | **Mis cuentas** | Tus cuentas de Google, Microsoft y otras, con acceso a su actividad y dispositivos, y los inicios de sesión del PC. |
| 🧽 | **Limpieza** | Mapa del disco al estilo WizTree, con lo que se puede borrar sin miedo. |
| 📦 | **Aplicaciones** | Todo lo instalado (programas, componentes y Store), con tamaño, versión nueva y desinstalar. |
| 🖥️ | **Hardware** | Salud de los componentes y todos los dispositivos conectados, con su controlador y firmware. |
| 📈 | **Diagnóstico** | CPU por núcleo, memoria, disco y red en tiempo real. |

---

## 📸 Capturas

| | |
|---|---|
| ![Amenazas en el mundo](docs/capturas/12-amenazas-en-el-mundo.png) | ![Amenazas de un programa](docs/capturas/13-amenazas-programa.png) |
| ![Actualizaciones](docs/capturas/15-actualizaciones.png) | ![Inicio en modo claro](docs/capturas/14-inicio-claro.png) |
| ![Tráfico en vivo](docs/capturas/02-trafico-en-vivo.png) | ![Anti-ransomware](docs/capturas/03-anti-ransomware.png) |
| ![Modo contención](docs/capturas/04-modo-contencion.png) | ![Analizar archivo](docs/capturas/05-analizar-archivo.png) |
| ![Limpieza](docs/capturas/06-limpieza.png) | ![Hardware](docs/capturas/07-hardware-conectados.png) |
| ![Aplicaciones](docs/capturas/08-aplicaciones.png) | ![Procesos](docs/capturas/09-procesos-oscuro.png) |

<sub>Las capturas usan datos de ejemplo. En «Amenazas en vivo» el catálogo es real; los programas son de ejemplo.</sub>

---

## ⬇️ Descarga

En [**Releases**](../../releases):

| Versión | Para quién |
|---|---|
| **Portable** (`BlueShieldAA-x.y.z-Portable.zip`) | Se descomprime y se ejecuta. No instala nada: guarda todo en su propia carpeta, así que la puedes llevar en un USB. |
| **Instalador** (`BlueShieldAA-x.y.z-Instalador.zip`) | Se instala en *Archivos de programa*. Es la única versión con el guardián anti-ransomware permanente. |

**Requisitos:** Windows 10 u 11 de 64 bits, [WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/) (viene con Windows 11) y permisos de administrador.

---

## 🔒 Privacidad

- **Sin cuentas, sin telemetría y sin servidor propio.** Nunca te pide claves ni contraseñas de ningún servicio.
- Solo consulta **servicios públicos y gratuitos que no piden clave**:
  - **CISA KEV** (o su espejo oficial en GitHub): el catálogo de fallos explotados.
  - **Programa CVE** (cvelistV5 en GitHub): la ficha de cada fallo.
  - **FIRST EPSS**: la probabilidad de ataque.
  - **winget**, **Team Cymru** (dueño y país de una IP, por DNS), **AlienVault OTX**, **CIRCL hashlookup**, **XposedOrNot** y **Have I Been Pwned**. Las contraseñas se comprueban por k-anonimato: la contraseña nunca sale del equipo.
- **De tu equipo no sale nada que te identifique.** Los datos se piden por número de CVE o por huella de archivo, nunca enviando la lista de lo que tienes instalado.
- Las reglas de análisis están en `reglas-analisis.json`, en texto plano, para que cualquiera las revise.

---

## 🔧 Cómo está hecho

- **Go** nativo (sin CGO) + **WebView2**. La interfaz es un único `index.html` incrustado en el ejecutable.
- **APIs de Windows** directamente: WMI y COM (go-ole), IP Helper, Toolhelp, SetupAPI, SCM, PDH, WinVerifyTrust, wevtapi, NetAPI, Windows Update Agent… **sin PowerShell**.
- Se compila desde Linux por compilación cruzada, con instalador **NSIS**.
- La lógica (motor de amenazas, emparejado de programas, analizador de archivos, actualizador…) tiene **pruebas automáticas**, que usan datos públicos reales de CISA y del programa CVE.

```
build/                    Parches de la interfaz (p01…p23.py), estilos (new.css) y fuentes
orig/                     Interfaz base sobre la que se aplican los parches
src/native/app/           Código Go: motor, amenazas, actualizador, analizadores, guardián
src/native/app/testdata/  Datos públicos reales para las pruebas (CISA KEV, fichas CVE)
src/native/third_party/   Dependencias incluidas (go-webview2, go-ole, golang.org/x/sys)
src/exe/                  Instalador NSIS
```

### Compilar

Requisitos (Linux): Go 1.24+, Python 3, `binutils-mingw-w64` (windres) y `nsis` (makensis).

```bash
python3 build/apply.py        # genera src/native/app/web/index.html
bash src/native/build.sh      # pruebas, BlueShieldAA.exe e instalador
```

Las pruebas de la lógica (`go test` en `src/native/app`) funcionan en cualquier sistema.

---

## 🚧 Estado

Proyecto personal en desarrollo activo. Las funciones que tocan el sistema (contención anti-ransomware, cortafuegos, servicios) actúan **solo en el propio equipo** y empiezan en modo simulacro. Úsalo bajo tu responsabilidad y revisa lo que hace antes de activarlo.

## 📄 Licencia

[MIT](LICENSE). Incluye [go-webview2](src/native/third_party/go-webview2/LICENSE) (MIT), [go-ole](src/native/third_party/go-ole/LICENSE) (MIT) y [golang.org/x/sys](src/native/third_party/sys/LICENSE) (BSD-3-Clause), cada una con su licencia.
