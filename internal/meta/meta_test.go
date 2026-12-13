package meta

import (
	"encoding/base64"
	"errors"
	"testing"

	"go.mau.fi/mautrix-meta/pkg/messagix/loginerrors"
	"maunium.net/go/mautrix/bridgev2"
	"maunium.net/go/mautrix/event"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

func TestMessagixStepsMapToTheConnectorSteps(t *testing.T) {
	p, _ := testProvider(t)
	for id, want := range map[string]provider.StepKind{
		"fi.mau.meta.messengerlite.email_password": provider.StepPassword,
		"fi.mau.meta.messengerlite.totp":           provider.StepCode,
		"fi.mau.meta.messengerlite.sms":            provider.StepCode,
		"fi.mau.meta.messengerlite.afad_wait":      provider.StepApproval,
	} {
		got, err := p.stepOf(&bridgev2.LoginStep{StepID: id})
		if err != nil || got.Kind != want {
			t.Fatalf("%s: %v %v", id, got, err)
		}
	}
	choose, err := p.stepOf(&bridgev2.LoginStep{StepID: "x.mfa_type", UserInputParams: &bridgev2.LoginUserInputParams{Fields: []bridgev2.LoginInputDataField{{ID: "mfatype", Options: []string{"Authentication app", "Google", "Text message (SMS)", "Approve from another device"}}}}})
	if err != nil || len(choose.Methods) != 3 {
		t.Fatalf("choose: %v %v", choose, err)
	}
	if label, ok := p.methodLabel(provider.MethodSMS); !ok || label != "Text message (SMS)" {
		t.Fatalf("label %q", label)
	}
	if _, err := p.stepOf(&bridgev2.LoginStep{StepID: "x.mfa_type", UserInputParams: &bridgev2.LoginUserInputParams{Fields: []bridgev2.LoginInputDataField{{Options: []string{"Use a passkey"}}}}}); !errors.Is(err, &provider.LoginError{Code: provider.ErrCodeNoSupportedMFA}) {
		t.Fatalf("passkey only: %v", err)
	}
	for id, want := range map[string]provider.LoginError{
		"x.captcha":              {Code: provider.ErrCodeTextCaptcha},
		"x.recaptcha":            {Code: provider.ErrCodeReCaptcha},
		"x.dialog":               {Code: provider.ErrCodeChallenge, Step: "dialog"},
		"x.choose_contact_point": {Code: provider.ErrCodeChallenge, Step: "choose_contact_point"},
	} {
		var got *provider.LoginError
		if _, err := p.stepOf(&bridgev2.LoginStep{StepID: id}); !errors.As(err, &got) || *got != want {
			t.Fatalf("%s should end the sign-in as %v: %v", id, want, err)
		}
	}
}

func TestMessagixErrorsMapToCodesWithoutMetasText(t *testing.T) {
	for _, c := range []struct {
		in   error
		want provider.LoginErrorCode
	}{
		{loginerrors.RateLimited, provider.ErrCodeRateLimited},
		{loginerrors.PhoneNumber, provider.ErrCodePhoneNumber},
		{loginerrors.AFADStopped, provider.ErrCodeAFADStopped},
		{loginerrors.AccountSuspended, provider.ErrCodeAccountSuspended},
		{loginerrors.Checkpoint, provider.ErrCodeCheckpoint},
		{errors.New("anything else"), provider.ErrCodeUnknown},
	} {
		in, want := c.in, c.want
		got, _ := provider.LoginErrorCodeOf(mapError(in))
		if got != want {
			t.Fatalf("%v: got %s", in, got)
		}
	}
}

func TestInputsAreNamedAfterTheStep(t *testing.T) {
	p, _ := testProvider(t)
	in, _ := p.inputFor(provider.LoginInput{Kind: provider.InputCode, Code: "123456"}, "fi.mau.meta.messengerlite.sms")
	if in["sms_code"] != "123456" || len(in) != 1 {
		t.Fatalf("%v", in)
	}
	in, _ = p.inputFor(provider.LoginInput{Kind: provider.InputPassword, Username: "u", Password: "p"}, "")
	if in["username"] != "u" || in["password"] != "p" {
		t.Fatalf("%v", in)
	}
}

func captchaStep(files ...*bridgev2.LoginUserInputAttachment) *bridgev2.LoginStep {
	return &bridgev2.LoginStep{StepID: "x.captcha", UserInputParams: &bridgev2.LoginUserInputParams{Attachments: files}}
}

func TestACaptchasPictureAndAudioArePassedOn(t *testing.T) {
	p, _ := testProvider(t)
	png := []byte("\x89PNG\r\n\x1a\n picture")
	file := func(kind event.MessageType, mime string, content []byte) *bridgev2.LoginUserInputAttachment {
		return &bridgev2.LoginUserInputAttachment{Type: kind, Content: content, Info: bridgev2.LoginUserInputAttachmentInfo{MimeType: mime}}
	}
	// The picture's type is its bytes', whatever Meta calls it.
	got, err := p.stepOf(captchaStep(file(event.MsgImage, "image/x-odd", png), file(event.MsgAudio, "audio/mpeg; charset=x", []byte("sound"))))
	if err != nil || got.Kind != provider.StepCaptcha || got.Captcha != (provider.Captcha{Image: "data:image/png;base64," + base64.StdEncoding.EncodeToString(png), Audio: "data:audio/mpeg;base64,c291bmQ="}) {
		t.Fatalf("%v %v", got, err)
	}
	// Audio no browser plays, or too large, is left out: the picture is enough.
	for _, a := range []*bridgev2.LoginUserInputAttachment{file(event.MsgAudio, "audio/amr", []byte("x")), file(event.MsgAudio, "audio/mpeg", make([]byte, maxCaptchaAudio+1))} {
		if got, err := p.stepOf(captchaStep(file(event.MsgImage, "image/png", png), a)); err != nil || got.Captcha.Audio != "" || got.Captcha.Image == "" {
			t.Fatalf("%v %v", got.Captcha.Audio, err)
		}
	}
	// No picture a browser shows: the sign-in ends as before.
	for _, i := range []*bridgev2.LoginUserInputAttachment{nil, file(event.MsgImage, "image/png", nil), file(event.MsgImage, "image/png", []byte("<svg onload=x>")), file(event.MsgImage, "image/png", append(png, make([]byte, maxCaptchaImage)...))} {
		if _, err := p.stepOf(captchaStep(i)); !errors.Is(err, &provider.LoginError{Code: provider.ErrCodeTextCaptcha}) {
			t.Fatalf("%v", err)
		}
	}
	in, err := p.inputFor(provider.LoginInput{Kind: provider.InputCaptcha, Code: "x7Kp2"}, "x.captcha")
	if err != nil || len(in) != 1 || in["captcha_code"] != "x7Kp2" {
		t.Fatalf("%v %v", in, err)
	}
}
