package mail

import "strings"

// The links carry the token in the URL fragment, which browsers never send to the server and
// which therefore stays out of every log.

// VerifyEmail is the address verification mail (valid 48 hours).
func VerifyEmail(instanceName, publicURL, to, token string) Message {
	link := publicURL + "/verify-email#token=" + token
	return Message{
		To:      to,
		Subject: "驗證你的電子郵件 / Verify your email address",
		Body: lines(
			"你好，",
			"",
			"請開啟下方連結，驗證你在「"+instanceName+"」使用的電子郵件地址（48 小時內有效）：",
			link,
			"",
			"如果你沒有註冊或變更過電子郵件，請忽略這封信。",
			"",
			"----",
			"",
			"Hello,",
			"",
			"Open the link below to verify your email address for \""+instanceName+"\" (valid for 48 hours):",
			link,
			"",
			"If you did not sign up or change your email address, you can ignore this message.",
		),
	}
}

// ResetPassword is the password reset mail (valid 1 hour).
func ResetPassword(instanceName, publicURL, to, token string) Message {
	link := publicURL + "/reset-password#token=" + token
	return Message{
		To:      to,
		Subject: "重設密碼 / Reset your password",
		Body: lines(
			"你好，",
			"",
			"有人要求重設「"+instanceName+"」帳號的密碼。請開啟下方連結設定新密碼（1 小時內有效，只能使用一次）：",
			link,
			"",
			"如果不是你本人操作，請忽略這封信，密碼不會改變。",
			"",
			"----",
			"",
			"Hello,",
			"",
			"Someone asked to reset the password of your \""+instanceName+"\" account. Open the link below to choose a new one (valid for 1 hour, single use):",
			link,
			"",
			"If this was not you, ignore this message; your password stays the same.",
		),
	}
}

func lines(l ...string) string { return strings.Join(l, "\n") + "\n" }

// Security events a notification mail can report.
const (
	EventPasskeyAdded     = "passkey_added"
	EventPasskeyRemoved   = "passkey_removed"
	EventPasswordSet      = "password_set"
	EventPasswordRemoved  = "password_removed"
	EventPasswordReset    = "password_reset"
	EventRecoveryRedeemed = "recovery_redeemed"
)

var securityText = map[string][2]string{
	EventPasskeyAdded:     {"新增了一把 Passkey", "A passkey was added"},
	EventPasskeyRemoved:   {"移除了一把 Passkey", "A passkey was removed"},
	EventPasswordSet:      {"設定了登入密碼", "A password was set"},
	EventPasswordRemoved:  {"移除了登入密碼（改為只用 Passkey 登入）", "The password was removed (the account now signs in with passkeys only)"},
	EventPasswordReset:    {"以電子郵件重設了密碼，所有裝置已登出", "The password was reset by email and every device was signed out"},
	EventRecoveryRedeemed: {"以管理員發出的復原連結設定了密碼，所有裝置已登出", "A password was set with an administrator's recovery link and every device was signed out"},
}

// SecurityNotice tells the owner that the sign-in methods of the account changed.
func SecurityNotice(instanceName, to, event string) Message {
	t, ok := securityText[event]
	if !ok {
		t = [2]string{"帳號的登入方式有變更", "The sign-in methods of the account changed"}
	}
	return Message{
		To:      to,
		Subject: "帳號安全通知 / Account security notice",
		Body: lines(
			"你好，",
			"",
			"你在「"+instanceName+"」的帳號："+t[0]+"。",
			"",
			"如果不是你本人操作，請立即登入檢查你的裝置與登入方式，並聯絡管理員。",
			"",
			"----",
			"",
			"Hello,",
			"",
			"Your \""+instanceName+"\" account: "+t[1]+".",
			"",
			"If this was not you, sign in right away, review your devices and sign-in methods, and contact the administrator.",
		),
	}
}
