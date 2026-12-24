package main

import (
	"fmt"
	"strings"
)

// wuErrText: lo que significa un código de error de Windows Update, en cristiano.
func wuErrText(code uint32) string {
	m := map[uint32]string{
		0x80240016: "Windows Update ya está instalando otra cosa ahora mismo",
		0x80240044: "Windows no deja instalar actualizaciones desde aquí (hace falta abrir BlueShieldAA como administrador)",
		0x80070005: "acceso denegado (hace falta abrir BlueShieldAA como administrador)",
		0x80070422: "el servicio «Windows Update» está desactivado",
		0x8024001E: "el servicio Windows Update se está apagando o reiniciando",
		0x80240024: "Windows ya no ofrece esta actualización (quizá ya está instalada o la ha sustituido otra)",
		0x8024000B: "la instalación se ha cancelado",
		0x80240022: "Windows no ha podido instalar ninguna de las actualizaciones",
		0x8024200D: "Windows necesita descargar más datos de la actualización; vuelve a intentarlo",
		0x80242014: "la actualización terminará de instalarse al reiniciar",
		0x80240017: "esta actualización no sirve para este equipo",
		0x8024402C: "no hay conexión con los servidores de Windows Update",
		0x80072EE2: "se ha agotado el tiempo de conexión con Windows Update",
		0x80072EFD: "no se puede conectar con los servidores de Windows Update",
		0x80072F8F: "la fecha u hora del equipo no es correcta, o falla la conexión segura",
		0x80070070: "no hay espacio suficiente en el disco",
		0x8024A105: "Windows Update necesita reiniciar el equipo antes de seguir",
		0x80240031: "el archivo de la actualización está dañado; vuelve a intentarlo",
		0x80246007: "la descarga no ha terminado; vuelve a intentarlo",
		0x80246008: "el servicio de transferencia en segundo plano (BITS) no funciona",
		0x8024002E: "Windows Update está bloqueado por una directiva del equipo",
		0x800F0922: "falta espacio en la partición reservada del sistema o falla la conexión",
		0x800F081F: "faltan archivos de Windows que necesita la actualización",
		0x80073712: "faltan o están dañados archivos de Windows que necesita la actualización",
	}
	if t, ok := m[code]; ok {
		return fmt.Sprintf("%s (código 0x%08X)", t, code)
	}
	return fmt.Sprintf("Windows Update ha devuelto el código 0x%08X", code)
}

// wuRetryable: errores que suelen arreglarse probando otra vez (o dejando que lo haga Windows).
func wuRetryable(code uint32) bool {
	switch code {
	case 0x80240016, 0x8024001E, 0x8024200D, 0x80246007, 0x80240031, 0x8024402C, 0x80072EE2, 0x80072EFD:
		return true
	}
	return false
}

// isDefenderSig: actualización de firmas de Microsoft Defender (la de todos los días).
func isDefenderSig(title, kb string) bool {
	t := strings.ToLower(title)
	return kb == "2267602" || strings.Contains(t, "kb2267602") || (strings.Contains(t, "defender") &&
		(strings.Contains(t, "inteligencia de seguridad") || strings.Contains(t, "security intelligence") || strings.Contains(t, "definition update") || strings.Contains(t, "actualización de definiciones")))
}
