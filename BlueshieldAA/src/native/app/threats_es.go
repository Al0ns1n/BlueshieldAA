package main

// Traducción al español de los fallos del catálogo, SIN servicios externos: los títulos y las
// descripciones de CISA siguen siempre las mismas plantillas («Google Chromium V8 Type Confusion
// Vulnerability», «… contains a use-after-free vulnerability that allows a remote attacker to
// execute arbitrary code via a crafted HTML page»), así que se traducen con un diccionario de
// tipos de fallo y frases de impacto. El texto original en inglés se sigue enseñando.

import (
	"regexp"
	"sort"
	"strings"
)

var vulnTypesES = map[string]string{
	"remote code execution": "Ejecución remota de código", "arbitrary code execution": "Ejecución de código arbitrario",
	"code execution": "Ejecución de código", "remote command execution": "Ejecución remota de órdenes", "command execution": "Ejecución de órdenes",
	"privilege escalation": "Escalada de privilegios", "kernel privilege escalation": "Escalada de privilegios en el núcleo",
	"elevation of privilege": "Escalada de privilegios", "improper privilege management": "Gestión incorrecta de privilegios",
	"use-after-free": "Uso de memoria después de liberarla", "use after free": "Uso de memoria después de liberarla",
	"os command injection": "Inyección de órdenes del sistema", "command injection": "Inyección de órdenes", "code injection": "Inyección de código",
	"sql injection": "Inyección SQL", "xml injection": "Inyección XML", "argument injection": "Inyección de argumentos", "injection": "Inyección",
	"server-side template injection": "Inyección en plantillas del servidor",
	"path traversal":                 "Salto de directorios", "directory traversal": "Salto de directorios", "absolute path traversal": "Salto de directorios",
	"relative path traversal": "Salto de directorios", "link following": "Seguimiento de enlaces",
	"memory corruption": "Corrupción de memoria", "type confusion": "Confusión de tipos",
	"buffer overflow": "Desbordamiento de búfer", "stack-based buffer overflow": "Desbordamiento de búfer en la pila",
	"heap-based buffer overflow": "Desbordamiento de búfer en el montículo", "heap buffer overflow": "Desbordamiento de búfer en el montículo",
	"integer overflow": "Desbordamiento de entero", "integer overflow or wraparound": "Desbordamiento de entero",
	"out-of-bounds write": "Escritura fuera de los límites de memoria", "out of bounds write": "Escritura fuera de los límites de memoria",
	"out-of-bounds read": "Lectura fuera de los límites de memoria", "out-of-bounds read and write": "Lectura y escritura fuera de los límites de memoria",
	"out-of-bounds memory access": "Acceso a memoria fuera de límites", "double free": "Doble liberación de memoria",
	"untrusted pointer dereference": "Uso de un puntero no fiable", "race condition": "Condición de carrera",
	"deserialization of untrusted data": "Deserialización de datos no fiables", "deserialization": "Deserialización insegura", "insecure deserialization": "Deserialización insegura",
	"authentication bypass": "Saltarse el inicio de sesión", "authentication bypass by spoofing": "Saltarse el inicio de sesión por suplantación",
	"authentication bypass using an alternate path or channel": "Saltarse el inicio de sesión por otra vía",
	"improper authentication":                                  "Autenticación incorrecta", "missing authentication": "Falta de autenticación",
	"missing authentication for critical function": "Función crítica sin autenticación", "weak authentication": "Autenticación débil",
	"information disclosure": "Fuga de información", "exposure of sensitive information to an unauthorized actor": "Fuga de información sensible",
	"improper input validation": "Validación incorrecta de datos", "improper access control": "Control de acceso incorrecto",
	"incorrect authorization": "Autorización incorrecta", "improper authorization": "Autorización incorrecta", "missing authorization": "Falta de autorización",
	"cross-site scripting (xss)": "Inyección de código en páginas (XSS)", "cross-site scripting": "Inyección de código en páginas (XSS)",
	"persistent cross-site scripting (xss)": "Inyección persistente de código en páginas (XSS)",
	"cross-site request forgery (csrf)":     "Falsificación de peticiones (CSRF)", "server-side request forgery (ssrf)": "Falsificación de peticiones desde el servidor (SSRF)",
	"server-side request forgery": "Falsificación de peticiones desde el servidor (SSRF)",
	"security feature bypass":     "Saltarse una protección de seguridad", "sandbox bypass": "Salida del aislamiento (sandbox)", "sandbox escape": "Salida del aislamiento (sandbox)",
	"denial-of-service": "Denegación de servicio", "denial of service": "Denegación de servicio",
	"unrestricted upload of file with dangerous type": "Subida de archivos peligrosos", "unrestricted file upload": "Subida de archivos sin restricción",
	"arbitrary file upload": "Subida de archivos arbitrarios", "unrestricted upload of file": "Subida de archivos sin restricción",
	"improper restriction of xml external entity reference": "Entidades XML externas (XXE)",
	"use of hard-coded credentials":                         "Contraseñas fijas en el código", "insecure default password": "Contraseña por defecto insegura",
	"embedded malicious code": "Código malicioso incrustado", "incorrect default permissions": "Permisos por defecto incorrectos",
	"spoofing": "Suplantación", "platform spoofing": "Suplantación", "unspecified": "Fallo sin detallar",
	"improper certificate validation": "Validación incorrecta de certificados", "protection mechanism failure": "Fallo de un mecanismo de protección",
	"download of code without integrity check":                                "Descarga de código sin comprobar su integridad",
	"improper restriction of operations within the bounds of a memory buffer": "Acceso fuera de los límites de memoria",
	"improper check for unusual or exceptional conditions":                    "Comprobación incorrecta de condiciones excepcionales",
	"heap corruption": "Corrupción del montículo de memoria", "uninitialized memory": "Memoria sin inicializar",
	"inappropriate implementation": "Implementación inadecuada", "insufficient data validation": "Validación de datos insuficiente",
	"insufficient policy enforcement": "Aplicación insuficiente de la política de seguridad", "improper locking": "Bloqueo incorrecto",
	"external control of file name or path": "Control externo de rutas de archivo", "unsafe reflection": "Reflexión insegura",
	"mark of the web (motw) security feature bypass":                        "Saltarse la marca «descargado de Internet» (MOTW)",
	"smartscreen security feature bypass":                                   "Saltarse SmartScreen",
	"incorrect permission assignment for critical resource":                 "Permisos incorrectos en un recurso crítico",
	"improper encoding or escaping of output":                               "Codificación incorrecta de la salida",
	"unprotected alternate channel":                                         "Canal alternativo sin proteger",
	"improper neutralization of special elements in data query logic":       "Inyección en consultas de datos",
	"missing user interaction for potentially unsafe action":                "Acción peligrosa sin confirmación del usuario",
	"external control of critical state data":                               "Control externo de datos críticos",
	"use of cryptographically weak pseudo-random number generator (prng)":   "Números aleatorios débiles",
	"not failing securely":                                                  "Fallo no seguro",
	"improper validation of specified type of input":                        "Validación incorrecta del tipo de datos",
	"unexpected status code or return value":                                "Valor de retorno inesperado",
	"improper neutralization of delimiters":                                 "Inyección por delimitadores",
	"incorrect resource transfer between spheres":                           "Transferencia incorrecta de recursos",
	"insufficient granularity of access control":                            "Control de acceso poco preciso",
	"inclusion of functionality from untrusted control sphere":              "Inclusión de código de origen no fiable",
	"files or directories accessible to external parties":                   "Archivos accesibles desde fuera",
	"insecure default initialization of resource":                           "Configuración inicial insegura",
	"improper neutralization of special elements used in a template engine": "Inyección en plantillas",
	"resource management errors":                                            "Errores de gestión de recursos",
	"http tunneling":                                                        "Túnel HTTP",
}

// ProductES: nombre del producto con su fabricante delante si no lo lleva («Drupal Core»).
func ProductES(vendor, product string) string {
	if vendor == "" || strings.HasPrefix(strings.ToLower(product), strings.ToLower(vendor)) || strings.EqualFold(vendor, product) {
		return product
	}
	return vendor + " " + product
}

var vtKeys = func() []string {
	l := make([]string, 0, len(vulnTypesES))
	for k := range vulnTypesES {
		l = append(l, k)
	}
	sort.Slice(l, func(i, j int) bool { return len(l[i]) > len(l[j]) })
	return l
}()

var reVulnSuffix = regexp.MustCompile(`(?i)\s*vulnerabilit(y|ies)\s*$`)

// TitleES: «Google Chromium V8 Type Confusion Vulnerability» → «Confusión de tipos en Google Chromium V8».
func TitleES(name string) string {
	n := strings.TrimSpace(reVulnSuffix.ReplaceAllString(name, ""))
	ln := strings.ToLower(n)
	for _, k := range vtKeys {
		if strings.HasSuffix(ln, " "+k) || ln == k {
			comp := strings.TrimSpace(n[:len(n)-len(k)])
			if comp == "" {
				return vulnTypesES[k]
			}
			return vulnTypesES[k] + " en " + comp
		}
	}
	return "Fallo de seguridad: " + n
}

type esRule struct {
	re *regexp.Regexp
	es string
}

func rx(s string) *regexp.Regexp { return regexp.MustCompile(`(?i)` + s) }

var esAttacker = []esRule{
	{rx(`unauthenticated,? remote attacker|remote,? unauthenticated attacker|unauthenticated attacker`), "un atacante sin usuario ni contraseña"},
	{rx(`authenticated,? remote attacker|remote,? authenticated attacker|authenticated (attacker|user)|privileged attacker`), "un atacante que ya tenga una cuenta"},
	{rx(`local,? (authenticated )?attacker|locally authenticated`), "alguien con acceso al equipo"},
	{rx(`remote attacker|remote actor|attacker located remotely`), "un atacante a distancia"},
	{rx(`physical`), "alguien con acceso físico al dispositivo"},
	{rx(`attacker|actor|threat actors?`), "un atacante"},
}

var esImpact = []esRule{
	{rx(`sandbox escape|escape the sandbox|escape (from )?(the )?(renderer )?sandbox`), "salir del aislamiento del navegador y llegar al equipo"},
	{rx(`gain (system|root) privileges|escalate privileges|elevate privileges|privilege escalation|gain (elevated|higher|administrator|admin(istrative)?) privileges|obtain (system|root)`), "conseguir permisos de administrador (SYSTEM)"},
	{rx(`execute arbitrary (code|commands)|code execution|run arbitrary code|execute (malicious )?code|execute commands|command execution`), "ejecutar el código que quiera en el equipo"},
	{rx(`heap corruption|memory corruption|corrupt memory`), "corromper la memoria, lo que suele acabar en ejecución de código"},
	{rx(`bypass (the )?authentication|authentication bypass|bypass login|without authentication|gain (unauthorized )?access`), "entrar sin la contraseña"},
	{rx(`bypass .*(security|protection|feature|smartscreen|mark of the web|motw)|security feature bypass`), "saltarse una protección de seguridad"},
	{rx(`upload (arbitrary|malicious) files?|unrestricted upload`), "subir archivos peligrosos"},
	{rx(`read arbitrary files|disclos|information disclosure|leak|obtain sensitive information|access sensitive`), "leer información que debería estar protegida"},
	{rx(`cross-site scripting|inject (arbitrary )?(web )?script|xss`), "meter código en páginas que verán otras personas"},
	{rx(`denial[- ]of[- ]service|crash|cause a dos`), "bloquear o colgar el programa"},
	{rx(`spoof`), "suplantar contenido o identidades"},
	{rx(`take over|takeover`), "hacerse con el control"},
	{rx(`delete arbitrary files|write arbitrary files|create files`), "crear o borrar archivos donde quiera"},
}

var esVector = []esRule{
	{rx(`crafted html page|crafted web ?page|malicious (web ?)?(page|site|website)|visit(ing)? a (specially crafted|malicious)`), " con solo visitar una página web preparada"},
	{rx(`crafted pdf|malicious pdf`), " al abrir un PDF preparado"},
	{rx(`crafted (archive|zip|rar)|archive file`), " al abrir un archivo comprimido preparado"},
	{rx(`crafted (document|office|rtf|word|excel)`), " al abrir un documento preparado"},
	{rx(`preview pane|crafted e-?mail|malicious e-?mail|via email`), " con un correo preparado"},
	{rx(`crafted (file|image|font|media)|malicious file|open(ing)? a (specially crafted|malicious) file`), " al abrir un archivo preparado"},
	{rx(`crafted (http|https|network) request|crafted packet|over the network|via (the )?network|network-adjacent`), " a través de la red"},
}

func firstES(rules []esRule, s string) string {
	for _, r := range rules {
		if r.re.MatchString(s) {
			return r.es
		}
	}
	return ""
}

// DescES: resumen en español generado a partir de la descripción de CISA.
func DescES(product, name, desc string) string {
	if strings.TrimSpace(desc) == "" {
		return ""
	}
	t := strings.ToLower(TitleES(name))
	if strings.HasPrefix(t, "fallo de seguridad: ") {
		t = "seguridad"
	} else if i := strings.Index(t, " en "); i > 0 {
		t = t[:i]
	}
	who := firstES(esAttacker, desc)
	what := firstES(esImpact, desc)
	how := firstES(esVector, desc)
	s := product + " tiene un fallo"
	if t != "seguridad" {
		s += " de tipo «" + t + "»"
	} else {
		s += " de seguridad"
	}
	switch {
	case what != "" && who != "":
		s += " que permite a " + who + " " + what + how + "."
	case what != "":
		s += " que permite " + what + how + "."
	case who != "":
		s += " que puede aprovechar " + who + how + "."
	default:
		s += how + "."
	}
	if rx(`ransomware`).MatchString(desc) {
		s += " Se ha usado en ataques de ransomware."
	}
	return s
}
