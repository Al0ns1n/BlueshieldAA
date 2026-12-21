package main

import "testing"

func TestMsTaskOdd(t *testing.T) {
	for cmd, want := range map[string]bool{
		`%windir%\system32\sc.exe start w32time task_started`:                        false,
		`C:\Program Files\Microsoft Office\root\Office16\sdxhelper.exe`:              false,
		`%LocalAppData%\Microsoft\OneDrive\OneDriveStandaloneUpdater.exe /reporting`: false,
		`BthUdTask.exe $(Arg0)`:                                                         false,
		`C:\Users\ana\AppData\Roaming\svchost.exe`:                                      true,
		`powershell.exe -w hidden -enc SQBFAFgA`:                                        true,
		`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -windowstyle hidden`: true,
	} {
		if msTaskOdd(cmd) != want {
			t.Errorf("%q: %v", cmd, !want)
		}
	}
}
