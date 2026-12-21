//go:build windows

package main

// Funciones de la sección Correo que llama la interfaz (window.mlXxx).

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

var mailSvc *MailService

func errStr(err error) string {
	if err == nil {
		return ""
	}
	return friendlyMailErr(err)
}

func (a *App) bindMail(b func(string, any)) {
	e := a.E
	s := NewMailService(a.St.Dir, openURLAsUser, e.Log)
	mailSvc = s

	accView := func() []map[string]any {
		out := []map[string]any{}
		for _, x := range s.Accounts() {
			out = append(out, map[string]any{"id": x.ID, "provider": x.Provider, "email": x.Email, "auth": x.Auth,
				"imapHost": x.IMAPHost, "imapPort": x.IMAPPort, "smtpHost": x.SMTPHost, "smtpPort": x.SMTPPort, "smtpMode": x.SMTPMode,
				"hasPassword": x.Password != "", "signedIn": x.Refresh != ""})
		}
		return out
	}
	status := func() map[string]any {
		out := map[string]any{"exists": s.V.Exists(), "unlocked": s.V.Unlocked(), "portable": a.portable}
		if s.V.Unlocked() {
			out["accounts"] = accView()
			s.V.With(false, func(d *MailData) {
				out["msClientId"] = d.MSClientID
				out["settings"] = d.Settings
			})
		}
		return out
	}

	b("mlStatus", func() map[string]any { return status() })
	b("mlCreate", func(pw string) string {
		if s.V.Exists() {
			return "Ya hay una contraseña maestra creada."
		}
		if err := s.V.Create(pw); err != nil {
			return err.Error()
		}
		e.Log("ok", "✔ Correo: contraseña maestra creada")
		return ""
	})
	b("mlUnlock", func(pw string) string {
		if err := s.V.Unlock(pw); err != nil {
			if errors.Is(err, errWrongMaster) {
				return "Contraseña incorrecta."
			}
			return err.Error()
		}
		return ""
	})
	b("mlLock", func() { s.V.Lock() })
	b("mlChangeMaster", func(old, pw string) string {
		test := NewMailVault(a.St.Dir)
		if err := test.Unlock(old); err != nil {
			return "La contraseña actual no es correcta."
		}
		if err := s.V.ChangePassword(pw); err != nil {
			return err.Error()
		}
		e.Log("ok", "✔ Correo: contraseña maestra cambiada")
		return ""
	})
	b("mlForgetAll", func() string {
		// "He olvidado la contraseña": borra la bóveda y los escaneos (no toca los buzones)
		matches, _ := filepath.Glob(filepath.Join(a.St.Dir, "correo*"))
		for _, m := range matches {
			os.Remove(m)
		}
		s.V.Lock()
		e.Log("warn", "Correo: datos borrados (contraseña maestra olvidada)")
		return ""
	})

	// ---- cuentas ----
	b("mlSaveAccount", func(in AccountIn) map[string]any {
		acc, err := s.SaveAccount(in)
		if err != nil {
			return map[string]any{"error": err.Error()}
		}
		e.Log("ok", "✔ Correo: cuenta %s guardada", acc.Email)
		return map[string]any{"id": acc.ID, "auth": acc.Auth, "accounts": accView()}
	})
	b("mlRemoveAccount", func(id string) []map[string]any { s.RemoveAccount(id); return accView() })
	b("mlTestAccount", func(id string) map[string]any {
		n, err := s.TestAccount(id)
		return map[string]any{"folders": n, "error": errStr(err), "relogin": errors.Is(err, errNeedMSLogin)}
	})
	b("mlMSLogin", func(id string) string {
		if err := s.MSLogin(id); err != nil {
			return errStr(err)
		}
		return ""
	})
	b("mlSetClientID", func(cid string) string {
		cid = strings.TrimSpace(cid)
		if cid != "" && len(cid) != 36 {
			return "El ID de aplicación tiene este aspecto: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
		}
		return errStr(s.V.With(true, func(d *MailData) { d.MSClientID = cid }))
	})
	b("mlKnownServer", func(email string) map[string]any {
		dom := strings.ToLower(email[strings.LastIndexByte(email, '@')+1:])
		k, ok := knownMailServers[dom]
		if !ok {
			return map[string]any{}
		}
		ip, _ := strconv.Atoi(k[1])
		sp, _ := strconv.Atoi(k[3])
		return map[string]any{"imapHost": k[0], "imapPort": ip, "smtpHost": k[2], "smtpPort": sp, "smtpMode": k[4]}
	})
	b("mlSettings", func(inboxLimit, scanLimit int) {
		s.V.With(true, func(d *MailData) {
			if inboxLimit >= 20 && inboxLimit <= 2000 {
				d.Settings.InboxLimit = inboxLimit
			}
			if scanLimit >= 1000 && scanLimit <= 1000000 {
				d.Settings.ScanLimit = scanLimit
			}
		})
	})

	// ---- bandeja ----
	b("mlInbox", func(view string) InboxOut {
		lim := 100
		s.V.With(false, func(d *MailData) { lim = d.Settings.InboxLimit })
		if view != "trash" {
			view = "inbox"
		}
		return s.FetchFolder(view, lim)
	})
	b("mlRestore", func(keys []string) string { return errStr(s.RestoreMessages(keys)) })
	b("mlEmptyTrash", func(accIDs []string) map[string]any {
		n, err := s.EmptyTrash(accIDs)
		return map[string]any{"deleted": n, "error": errStr(err)}
	})
	b("mlMessage", func(key string) map[string]any {
		m, err := s.Message(key)
		if err != nil {
			return map[string]any{"error": errStr(err)}
		}
		return map[string]any{"msg": m}
	})
	b("mlAnalyze", func(key string) map[string]any {
		r, err := s.AnalyzeMessage(key)
		return map[string]any{"result": r, "error": errStr(err)}
	})
	b("mlAnalyzeRaw", func(raw string) *MailAnalysis { return s.AnalyzeRaw(raw) })
	b("mlSetLabels", func(keys, add, remove []string) map[string]any {
		ls, err := s.SetLabels(keys, add, remove)
		return map[string]any{"labels": ls, "error": errStr(err)}
	})
	b("mlSeen", func(keys []string, seen bool) string { return errStr(s.SetSeen(keys, seen)) })
	b("mlDelete", func(keys []string) string {
		err := s.DeleteMessages(keys)
		if err == nil {
			e.Log("ok", "✔ Correo: %d correo(s) a la papelera", len(keys))
		}
		return errStr(err)
	})
	b("mlSend", func(accID, to, subject, body, inReplyTo string) string {
		err := s.Send(accID, to, subject, body, inReplyTo)
		if err == nil {
			e.Log("ok", "✔ Correo enviado a %s", to)
		}
		return errStr(err)
	})
	b("mlUnsubMessage", func(key, mode string) map[string]any {
		r, err := s.UnsubMessage(key, mode)
		if err != nil {
			return map[string]any{"error": errStr(err)}
		}
		return map[string]any{"result": r}
	})
	b("mlOpenHTML", func(html string) string {
		dir := filepath.Join(os.TempDir(), "BlueShieldAA-correo")
		os.MkdirAll(dir, 0o700)
		// las copias anteriores se borran: el correo no se queda en disco
		if old, _ := os.ReadDir(dir); old != nil {
			for _, f := range old {
				if i, err := f.Info(); err == nil && time.Since(i.ModTime()) > 10*time.Minute {
					os.Remove(filepath.Join(dir, f.Name()))
				}
			}
		}
		p := filepath.Join(dir, "correo-"+time.Now().Format("150405")+".html")
		if err := os.WriteFile(p, []byte(mailHTMLForBrowser(html)), 0o600); err != nil {
			return err.Error()
		}
		openURLAsUser(p)
		return ""
	})
	b("mlOpenURL", func(u string) {
		l := strings.ToLower(u)
		if strings.HasPrefix(l, "https://") || strings.HasPrefix(l, "http://") {
			openURLAsUser(u)
		}
	})

	// ---- sitios y bajas ----
	b("mlScan", func(full bool) string { return errStr(s.ScanStart(full)) })
	b("mlScanPoll", func() map[string]any { return s.ScanPoll() })
	b("mlScanStop", func() { s.ScanStop() })
	b("mlSites", func() map[string]any { return s.Sites() })
	b("mlUnsubPreview", func(domains []string) map[string]any { return s.UnsubPreview(domains) })
	b("mlUnsub", func(domains []string, mode string) UnsubResult { return s.Unsubscribe(domains, mode) })
	b("mlJobUnsub", func(domains []string, mode string) string { return errStr(s.StartUnsubJob(domains, mode)) })
	b("mlJobDelete", func(domains []string, mode string) string { return errStr(s.StartDeleteJob(domains, mode)) })
	b("mlJobPoll", func() *MailJob { return s.JobPoll() })
	b("mlAccDelInfo", func(domain string) AccDelInfo { return s.AccDelInfo(domain) })
	b("mlAccDelMark", func(domain, method, detail string) string { return errStr(s.AccDelMark(domain, method, detail)) })
	b("mlAccDelSend", func(domain, acc, to, subject, body string) string {
		return errStr(s.AccDelSend(domain, acc, to, subject, body))
	})
	b("mlVerifyAccDel", func(domains []string) map[string]bool { return s.VerifyAccDel(domains) })
	b("mlVerifyUnsubs", func(domains []string) map[string]string { return s.VerifyUnsubs(domains) })
	b("mlOpenUnsubPages", func(items []map[string]string, mode string) int { return s.OpenUnsubPages(items, mode) })
	b("mlDeleteDomains", func(domains []string, mode string) map[string]any {
		n, err := s.DeleteFromDomains(domains, mode)
		return map[string]any{"moved": n, "error": errStr(err)}
	})
	b("mlHide", func(domains []string, hide bool) string { return errStr(s.SetHidden(domains, hide)) })
	b("mlExportCSV", func() string {
		p := filepath.Join(docsDir(), "Correo-sitios-"+time.Now().Format("2006-01-02_1504")+".csv")
		if os.WriteFile(p, s.SitesCSV(), 0o644) != nil {
			return ""
		}
		reveal(p)
		return p
	})
}
