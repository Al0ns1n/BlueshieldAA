package main

// Visor de eventos en directo: tipos comunes, canales y explicaciones en español de los eventos
// más habituales (para no tener que abrir el visor de Windows).

import (
	"fmt"
	"strings"
)

// EvtData: un dato con nombre de un evento.
type EvtData struct {
	Name  string `xml:"Name,attr" json:"n"`
	Value string `xml:",chardata" json:"v"`
}

// LiveEvt: un evento tal cual lo ve el visor.
type LiveEvt struct {
	Rec      uint64    `json:"rec"`
	Chan     string    `json:"chan"` // clave corta del canal (sys, app, sec…)
	Time     int64     `json:"t"`    // ms
	Level    int       `json:"lv"`   // 1 crítico, 2 error, 3 advertencia, 4 info, 5 detalle; 6 auditoría correcta, 7 auditoría errónea
	ID       int       `json:"id"`
	Provider string    `json:"prov"`
	Msg      string    `json:"msg"`
	Task     string    `json:"task,omitempty"`
	User     string    `json:"user,omitempty"`
	Data     []EvtData `json:"data,omitempty"`
	Help     *EvHelp   `json:"help,omitempty"`
}

// EvHelp: qué significa y si es grave.
type EvHelp struct {
	What string `json:"what"`
	Sev  string `json:"sev"` // normal | inofensivo | revisar | grave
	Hint string `json:"hint,omitempty"`
}

// EvChannel: un registro de Windows que se vigila.
type EvChannel struct {
	Key, Name, Path string
}

var EvChannels = []EvChannel{
	{"sys", "Sistema", "System"},
	{"app", "Aplicación", "Application"},
	{"sec", "Seguridad", "Security"},
	{"setup", "Instalación", "Setup"},
	{"def", "Defender", "Microsoft-Windows-Windows Defender/Operational"},
	{"wu", "Windows Update", "Microsoft-Windows-WindowsUpdateClient/Operational"},
	{"fw", "Cortafuegos", "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall"},
	{"ps", "PowerShell", "Microsoft-Windows-PowerShell/Operational"},
	{"rdp", "Escritorio remoto", "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational"},
}

func evChannel(key string) (EvChannel, bool) {
	for _, c := range EvChannels {
		if c.Key == key {
			return c, true
		}
	}
	return EvChannel{}, false
}

// evLevel: nivel visible. En Seguridad casi todo es nivel 0/4 con palabras clave de auditoría.
func evLevel(level int, keywords uint64) int {
	const auditFail, auditOK = 0x10000000000000, 0x20000000000000
	switch {
	case keywords&auditFail != 0:
		return 7
	case keywords&auditOK != 0 && (level == 0 || level == 4):
		return 6
	case level == 0:
		return 4
	}
	return level
}

// evFallbackMsg: si Windows no sabe formatear el mensaje, se montan los datos.
func evFallbackMsg(d []EvtData) string {
	var p []string
	for _, x := range d {
		v := strings.TrimSpace(x.Value)
		if v == "" || v == "-" {
			continue
		}
		if x.Name != "" {
			p = append(p, x.Name+": "+v)
		} else {
			p = append(p, v)
		}
		if len(p) >= 12 {
			break
		}
	}
	if len(p) == 0 {
		return "(Este evento no trae descripción)"
	}
	return strings.Join(p, "\n")
}

type evKey struct {
	prov string
	id   int
}

// evHelps: lo más habitual en un PC de casa. La clave es proveedor (en minúsculas, sin
// «Microsoft-Windows-») + id; «*» vale para cualquier proveedor.
var evHelps = map[evKey]EvHelp{
	{"kernel-power", 41}:                               {"El equipo se reinició sin apagarse bien (corte de luz, cuelgue, botón de encendido mantenido o pantallazo azul).", "revisar", "Si pasa a menudo: revisa la fuente de alimentación, la temperatura y los controladores."},
	{"eventlog", 6008}:                                 {"El apagado anterior fue inesperado.", "revisar", "Suele ir junto al evento 41 de Kernel-Power."},
	{"eventlog", 6005}:                                 {"Se inició el registro de eventos (el equipo acaba de arrancar).", "normal", ""},
	{"eventlog", 6006}:                                 {"Se detuvo el registro de eventos (apagado normal).", "normal", ""},
	{"eventlog", 6013}:                                 {"Tiempo que lleva encendido el equipo (se apunta una vez al día).", "normal", ""},
	{"eventlog", 1102}:                                 {"Alguien ha borrado el registro de Seguridad.", "grave", "Si no lo has hecho tú, es típico de un atacante que borra su rastro."},
	{"*", 1102}:                                        {"Alguien ha borrado el registro de Seguridad.", "grave", "Si no lo has hecho tú, es típico de un atacante que borra su rastro."},
	{"*", 104}:                                         {"Se ha borrado un registro de eventos.", "revisar", "Normal si lo has hecho tú o una herramienta de limpieza."},
	{"kernel-general", 12}:                             {"El sistema operativo ha arrancado.", "normal", ""},
	{"kernel-general", 13}:                             {"El sistema operativo se ha apagado.", "normal", ""},
	{"kernel-general", 1}:                              {"Se ha cambiado la hora del sistema.", "normal", "Lo hace Windows al sincronizar la hora."},
	{"kernel-boot", 27}:                                {"Tipo de arranque (inicio rápido o arranque completo).", "normal", ""},
	{"winlogon", 7001}:                                 {"Un usuario ha iniciado sesión.", "normal", ""},
	{"winlogon", 7002}:                                 {"Un usuario ha cerrado sesión.", "normal", ""},
	{"bugcheck", 1001}:                                 {"Pantallazo azul: el equipo se colgó y se reinició.", "grave", "El código del error indica la causa; suele ser un controlador o la memoria."},
	{"wer-systemerrorreporting", 1001}:                 {"Pantallazo azul: el equipo se colgó y se reinició.", "grave", "El código del error indica la causa; suele ser un controlador o la memoria."},
	{"windows error reporting", 1001}:                  {"Informe de errores de Windows (un programa falló o se colgó y se ha guardado el informe).", "normal", ""},
	{"application error", 1000}:                        {"Un programa se ha cerrado de golpe (se ha bloqueado).", "revisar", "Si es siempre el mismo, actualízalo o reinstálalo."},
	{"application hang", 1002}:                         {"Un programa dejó de responder y se cerró.", "revisar", ""},
	{".net runtime", 1026}:                             {"Un programa hecho en .NET se ha cerrado por un error.", "revisar", ""},
	{"service control manager", 7000}:                  {"Un servicio no ha podido arrancar.", "revisar", "Normal si es de un programa que ya desinstalaste."},
	{"service control manager", 7001}:                  {"Un servicio no ha arrancado porque depende de otro que falló.", "revisar", ""},
	{"service control manager", 7009}:                  {"Un servicio tardó demasiado en arrancar.", "inofensivo", "Pasa a veces al encender; solo preocupa si se repite y algo no funciona."},
	{"service control manager", 7011}:                  {"Un servicio tardó demasiado en responder.", "inofensivo", ""},
	{"service control manager", 7023}:                  {"Un servicio se detuvo con un error.", "revisar", ""},
	{"service control manager", 7031}:                  {"Un servicio se cerró inesperadamente (Windows lo reinicia).", "revisar", ""},
	{"service control manager", 7034}:                  {"Un servicio se cerró inesperadamente.", "revisar", ""},
	{"service control manager", 7036}:                  {"Un servicio ha cambiado de estado (iniciado o detenido).", "normal", ""},
	{"service control manager", 7040}:                  {"Se ha cambiado cómo arranca un servicio (automático, manual…).", "normal", "Lo hacen a menudo Windows Update y los instaladores."},
	{"service control manager", 7045}:                  {"Se ha instalado un servicio nuevo en el sistema.", "revisar", "Normal al instalar programas o controladores; si no has instalado nada, revísalo en Cambios."},
	{"distributedcom", 10016}:                          {"Aviso de permisos de componentes de Windows.", "inofensivo", "Es un aviso habitual de Windows: Microsoft dice que se puede ignorar."},
	{"distributedcom", 10010}:                          {"Un componente de Windows no se registró a tiempo.", "inofensivo", ""},
	{"distributedcom", 10005}:                          {"No se pudo iniciar un componente de Windows.", "inofensivo", ""},
	{"dns client events", 1014}:                        {"No se pudo resolver el nombre de una web (fallo de DNS).", "inofensivo", "Normal si se cortó Internet un momento."},
	{"time-service", 134}:                              {"No se pudo sincronizar la hora con el servidor.", "inofensivo", ""},
	{"disk", 7}:                                        {"El disco tiene sectores dañados.", "grave", "Haz una copia de seguridad cuanto antes y revisa la salud del disco en Hardware."},
	{"disk", 51}:                                       {"Error al escribir en el disco.", "revisar", "Si se repite, revisa el cable o la salud del disco."},
	{"disk", 153}:                                      {"El disco tardó en responder y se reintentó la operación.", "revisar", ""},
	{"ntfs", 55}:                                       {"La estructura de archivos del disco está dañada.", "grave", "Ejecuta «Comprobar disco» (chkdsk) y haz copia de seguridad."},
	{"ntfs", 98}:                                       {"Comprobación del volumen terminada.", "normal", ""},
	{"whea-logger", 1}:                                 {"El hardware ha informado de un error que se ha corregido.", "revisar", ""},
	{"whea-logger", 17}:                                {"Error corregido del bus PCI Express (tarjeta gráfica, SSD…).", "inofensivo", "Muy común; solo preocupa si hay cuelgues."},
	{"whea-logger", 18}:                                {"Error grave de hardware (procesador o memoria).", "grave", "Revisa temperaturas y quita cualquier overclock."},
	{"whea-logger", 19}:                                {"Error corregido del procesador o la memoria.", "revisar", ""},
	{"whea-logger", 47}:                                {"Error corregido de la memoria RAM.", "revisar", "Si se repite, pasa un test de memoria."},
	{"volsnap", 25}:                                    {"Se han borrado copias de seguridad de Windows (instantáneas) por falta de espacio.", "revisar", ""},
	{"vss", 8193}:                                      {"El servicio de instantáneas de volumen tuvo un error.", "inofensivo", ""},
	{"schannel", 36874}:                                {"Una conexión segura no se pudo establecer (cifrado no compatible).", "inofensivo", ""},
	{"schannel", 36887}:                                {"Se recibió un aviso de error en una conexión segura.", "inofensivo", ""},
	{"esent", 455}:                                     {"Un componente de Windows no encontró un archivo de su base de datos.", "inofensivo", ""},
	{"user profile service", 1530}:                     {"Windows detectó que algún programa dejó abierto el registro de tu usuario al cerrar sesión.", "inofensivo", ""},
	{"security-spp", 8198}:                             {"Error al comprobar la licencia de Windows u Office.", "revisar", ""},
	{"security-spp", 16384}:                            {"Se ha programado la siguiente comprobación de licencia.", "normal", ""},
	{"restartmanager", 10000}:                          {"Un instalador empezó a cerrar programas para actualizarse.", "normal", ""},
	{"restartmanager", 10001}:                          {"Un instalador terminó de actualizar.", "normal", ""},
	{"msiinstaller", 1033}:                             {"Se ha instalado un programa.", "normal", ""},
	{"msiinstaller", 1034}:                             {"Se ha desinstalado un programa.", "normal", ""},
	{"msiinstaller", 11707}:                            {"Instalación completada.", "normal", ""},
	{"msiinstaller", 11708}:                            {"Una instalación ha fallado.", "revisar", ""},
	{"msiinstaller", 11724}:                            {"Se ha desinstalado un programa.", "normal", ""},
	{"windowsupdateclient", 19}:                        {"Windows Update instaló una actualización.", "normal", ""},
	{"windowsupdateclient", 20}:                        {"Falló la instalación de una actualización.", "revisar", "Puedes reintentarla desde Actualizaciones."},
	{"windowsupdateclient", 43}:                        {"Windows Update empezó a instalar una actualización.", "normal", ""},
	{"windowsupdateclient", 44}:                        {"Windows Update empezó a descargar una actualización.", "normal", ""},
	{"windowsupdateclient", 25}:                        {"Windows Update no pudo buscar actualizaciones.", "revisar", ""},
	{"windowsupdateclient", 31}:                        {"Windows Update no pudo descargar una actualización.", "revisar", ""},
	{"windows defender", 1116}:                         {"Defender ha detectado una amenaza.", "grave", "Mira qué ha detectado y si la ha eliminado (evento 1117)."},
	{"windows defender", 1117}:                         {"Defender ha actuado contra una amenaza (cuarentena o eliminación).", "revisar", ""},
	{"windows defender", 1118}:                         {"Defender no pudo actuar contra una amenaza.", "grave", "Haz un análisis completo o sin conexión."},
	{"windows defender", 1119}:                         {"Defender no pudo actuar contra una amenaza por un error grave.", "grave", ""},
	{"windows defender", 1121}:                         {"Defender ha bloqueado una acción peligrosa (regla de reducción de ataques).", "revisar", ""},
	{"windows defender", 1125}:                         {"Defender ha bloqueado una web peligrosa (protección de red).", "revisar", ""},
	{"windows defender", 5001}:                         {"Se ha desactivado la protección en tiempo real de Defender.", "grave", "Si no lo has hecho tú, vuelve a activarla y analiza el equipo."},
	{"windows defender", 5004}:                         {"Se ha cambiado la configuración de la protección en tiempo real.", "revisar", ""},
	{"windows defender", 5007}:                         {"Se ha cambiado la configuración de Defender.", "normal", "Lo hacen las actualizaciones; revísalo si alguien añadió exclusiones."},
	{"windows defender", 5010}:                         {"Se ha desactivado el análisis de software espía de Defender.", "grave", ""},
	{"windows defender", 5012}:                         {"Se ha desactivado el análisis de virus de Defender.", "grave", ""},
	{"windows defender", 2000}:                         {"Defender actualizó sus firmas.", "normal", ""},
	{"windows defender", 2001}:                         {"Defender no pudo actualizar sus firmas.", "revisar", ""},
	{"windows defender", 1000}:                         {"Defender ha empezado un análisis.", "normal", ""},
	{"windows defender", 1001}:                         {"Defender ha terminado un análisis.", "normal", ""},
	{"security-auditing", 4624}:                        {"Inicio de sesión correcto (de una persona, un servicio o el propio sistema).", "normal", "Mira el «Tipo de inicio»: 10 es escritorio remoto, 3 es por red."},
	{"security-auditing", 4625}:                        {"Intento de inicio de sesión fallido (contraseña incorrecta o cuenta que no existe).", "revisar", "Muchos seguidos desde una dirección de fuera son un ataque para adivinar contraseñas."},
	{"security-auditing", 4634}:                        {"Se cerró una sesión.", "normal", ""},
	{"security-auditing", 4647}:                        {"El usuario cerró sesión.", "normal", ""},
	{"security-auditing", 4648}:                        {"Se usaron credenciales explícitas (por ejemplo «Ejecutar como»).", "normal", ""},
	{"security-auditing", 4672}:                        {"Se dieron permisos de administrador a una sesión.", "normal", "Pasa siempre al iniciar sesión un administrador o un servicio."},
	{"security-auditing", 4688}:                        {"Se ha creado un proceso.", "normal", ""},
	{"security-auditing", 4697}:                        {"Se ha instalado un servicio.", "revisar", ""},
	{"security-auditing", 4698}:                        {"Se ha creado una tarea programada.", "revisar", "Normal al instalar programas; si no, revísala en Cambios."},
	{"security-auditing", 4720}:                        {"Se ha creado una cuenta de usuario.", "revisar", "Si no la has creado tú, revísalo ya."},
	{"security-auditing", 4722}:                        {"Se ha activado una cuenta de usuario.", "revisar", ""},
	{"security-auditing", 4724}:                        {"Se ha cambiado la contraseña de una cuenta.", "revisar", ""},
	{"security-auditing", 4726}:                        {"Se ha borrado una cuenta de usuario.", "revisar", ""},
	{"security-auditing", 4732}:                        {"Se ha añadido una cuenta a un grupo (por ejemplo, Administradores).", "revisar", ""},
	{"security-auditing", 4740}:                        {"Una cuenta se ha bloqueado por demasiados intentos fallidos.", "revisar", ""},
	{"security-auditing", 4798}:                        {"Un programa consultó los grupos de un usuario.", "normal", ""},
	{"security-auditing", 4799}:                        {"Un programa consultó los miembros de un grupo.", "normal", ""},
	{"security-auditing", 5379}:                        {"Se leyeron credenciales guardadas del Administrador de credenciales.", "normal", "Lo hacen a menudo Windows y los navegadores."},
	{"security-auditing", 4616}:                        {"Se ha cambiado la hora del sistema.", "normal", ""},
	{"security-auditing", 4907}:                        {"Se cambiaron los permisos de auditoría de un objeto.", "normal", "Lo hacen las actualizaciones de Windows."},
	{"powershell", 4104}:                               {"Se ejecutó un bloque de código de PowerShell.", "normal", "Si ves comandos raros (descargas, código cifrado), revisa quién los lanzó."},
	{"powershell", 40961}:                              {"Se abrió la consola de PowerShell.", "normal", ""},
	{"powershell", 40962}:                              {"La consola de PowerShell está lista.", "normal", ""},
	{"windows firewall with advanced security", 2004}:  {"Se añadió una regla al cortafuegos.", "normal", "Lo hacen los programas al instalarse."},
	{"windows firewall with advanced security", 2006}:  {"Se borró una regla del cortafuegos.", "normal", ""},
	{"windows firewall with advanced security", 2003}:  {"Se cambió la configuración del cortafuegos.", "revisar", "Comprueba que sigue activado."},
	{"windows firewall with advanced security", 2097}:  {"Se añadió una regla al cortafuegos.", "normal", ""},
	{"windows firewall with advanced security", 2099}:  {"Se cambió una regla del cortafuegos.", "normal", ""},
	{"terminalservices-remoteconnectionmanager", 1149}: {"Alguien se ha conectado por escritorio remoto (usuario y contraseña correctos).", "revisar", "Si no has sido tú, desactiva el escritorio remoto y cambia la contraseña."},
	{"tpm-wmi", 1796}:                                  {"Aviso de actualización del arranque seguro.", "inofensivo", ""},
	{"tpm-wmi", 1801}:                                  {"Hay que actualizar los certificados del arranque seguro; Windows lo hará solo.", "inofensivo", ""},
	{"e1dexpress", 27}:                                 {"El cable de red se ha desconectado.", "inofensivo", ""},
	{"netwtw10", 7021}:                                 {"Aviso del controlador del Wi-Fi de Intel.", "inofensivo", ""},
	{"netwtw14", 7021}:                                 {"Aviso del controlador del Wi-Fi de Intel.", "inofensivo", ""},
	{"wlan-autoconfig", 8001}:                          {"Conectado a una red Wi-Fi.", "normal", ""},
	{"wlan-autoconfig", 8003}:                          {"Desconectado de una red Wi-Fi.", "normal", ""},
	{"wlan-autoconfig", 4001}:                          {"El servicio de Wi-Fi se ha iniciado.", "normal", ""},
	{"user32", 1074}:                                   {"Un programa o una persona pidió reiniciar o apagar el equipo.", "normal", "El mensaje dice quién y por qué."},
	{"ups", 1}:                                         {"Aviso del sistema de alimentación.", "normal", ""},
	{"directory-services-sam", 16977}:                  {"Aviso de la política de contraseñas.", "inofensivo", ""},
	{"directory-services-sam", 16962}:                  {"Aviso de configuración de seguridad de cuentas.", "inofensivo", ""},
	{"perflib", 1008}:                                  {"No se pudo cargar un contador de rendimiento.", "inofensivo", ""},
	{"securitycenter", 1}:                              {"Cambio de estado en el Centro de seguridad.", "normal", ""},
	{"securitycenter", 15}:                             {"El antivirus ha informado de su estado.", "normal", ""},
	{"wmi", 10}:                                        {"Un filtro de eventos de WMI no se pudo activar.", "inofensivo", "Aviso habitual tras actualizar o desinstalar programas."},
	{"wmi", 5858}:                                      {"Una consulta de WMI falló.", "inofensivo", ""},
	{"crypt32", 4107}:                                  {"No se pudo actualizar la lista de certificados raíz.", "inofensivo", "Normal si no había Internet en ese momento."},
	{"defrag", 258}:                                    {"Se optimizó una unidad.", "normal", ""},
	{"storsvc", 1001}:                                  {"Revisión periódica del almacenamiento.", "normal", ""},
	{"apphostregistrationverifier", 1}:                 {"Aviso al registrar una app de la Tienda.", "inofensivo", ""},
}

// EvHelpFor devuelve la explicación del evento, si se conoce.
func EvHelpFor(provider string, id int) *EvHelp {
	p := strings.ToLower(strings.TrimPrefix(provider, "Microsoft-Windows-"))
	if h, ok := evHelps[evKey{p, id}]; ok {
		return &h
	}
	// a veces el proveedor viene con otro nombre («Service Control Manager Eventlog Provider»)
	for k, h := range evHelps {
		if k.id == id && k.prov != "*" && strings.HasPrefix(p, k.prov) {
			return &h
		}
	}
	if h, ok := evHelps[evKey{"*", id}]; ok && id == 1102 {
		return &h
	}
	return nil
}

// evShort: primera línea útil del mensaje (para la lista).
func evShort(m string) string {
	for _, l := range strings.Split(m, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			if len([]rune(l)) > 220 {
				r := []rune(l)
				l = string(r[:220]) + "…"
			}
			return l
		}
	}
	return ""
}

func evXPathAfter(rec uint64, sinceMs int64) string {
	if rec > 0 {
		return fmt.Sprintf("*[System[EventRecordID > %d]]", rec)
	}
	if sinceMs > 0 {
		return fmt.Sprintf("*[System[TimeCreated[timediff(@SystemTime) <= %d]]]", sinceMs)
	}
	return "*"
}
