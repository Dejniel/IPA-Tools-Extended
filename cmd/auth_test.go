package cmd

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/majd/ipatool/v2/pkg/appstore"
	"github.com/majd/ipatool/v2/pkg/log"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("Login command", func() {
	var store *fakeLoginAppStore

	BeforeEach(func() {
		previousDependencies := dependencies
		DeferCleanup(func() { dependencies = previousDependencies })
		store = &fakeLoginAppStore{}
		dependencies.AppStore = store
		dependencies.Logger = log.NewLogger(log.Args{})
	})

	DescribeTable("requires credentials in non-interactive mode", func(args []string, message string) {
		cmd := loginCmd()
		cmd.SetContext(context.WithValue(context.Background(), interactiveKey, false))
		cmd.SetArgs(args)

		Expect(cmd.Execute()).To(MatchError(message))
		Expect(store.loginCalls).To(BeZero())
	},
		Entry("missing Apple ID", []string{"--password", "secret"}, "an Apple ID is required when not running in interactive mode; use the \"--email\" flag"),
		Entry("missing password", []string{"--email", "user@example.com"}, "password is required when not running in interactive mode; use the \"--password\" flag"),
	)

	DescribeTable("uses supplied credentials", func(interactive bool, appleID string) {
		cmd := loginCmd()
		cmd.SetContext(context.WithValue(context.Background(), interactiveKey, interactive))
		cmd.SetArgs([]string{"--email", appleID, "--password", "secret"})

		Expect(cmd.Execute()).To(Succeed())
		Expect(store.loginCalls).To(Equal(1))
		Expect(store.input).To(Equal(appstore.LoginInput{Email: appleID, Password: "secret"}))
	},
		Entry("interactive email", true, "user@example.com"),
		Entry("non-interactive email", false, "user@example.com"),
		Entry("interactive Chinese phone number", true, "+8613912345678"),
		Entry("non-interactive Chinese phone number", false, "+8613912345678"),
		Entry("interactive Indian phone number", true, "9123456789"),
		Entry("non-interactive Indian phone number", false, "9123456789"),
	)

	DescribeTable("prompts for an Apple ID", func(input, appleID, message string) {
		dir := GinkgoT().TempDir()
		inputPath := filepath.Join(dir, "stdin")
		Expect(os.WriteFile(inputPath, []byte(input), 0o600)).To(Succeed())
		stdin, err := os.Open(inputPath)
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(stdin.Close)
		stderr, err := os.Create(filepath.Join(dir, "stderr"))
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(stderr.Close)

		previousStdin, previousStderr := os.Stdin, os.Stderr
		os.Stdin, os.Stderr = stdin, stderr
		DeferCleanup(func() { os.Stdin, os.Stderr = previousStdin, previousStderr })

		cmd := loginCmd()
		cmd.SetContext(context.WithValue(context.Background(), interactiveKey, true))
		cmd.SetArgs([]string{"--password", "secret"})
		cmd.SilenceErrors = true
		cmd.SilenceUsage = true

		err = cmd.Execute()
		if message == "" {
			Expect(err).NotTo(HaveOccurred())
			Expect(store.loginCalls).To(Equal(1))
			Expect(store.input).To(Equal(appstore.LoginInput{Email: appleID, Password: "secret"}))
		} else {
			Expect(err).To(MatchError(message))
			Expect(store.loginCalls).To(BeZero())
		}

		prompt, err := os.ReadFile(stderr.Name())
		Expect(err).NotTo(HaveOccurred())
		Expect(string(prompt)).To(Equal("enter Apple ID (email address or phone number): "))
	},
		Entry("reads email without requiring a terminal", "user@example.com\n", "user@example.com", ""),
		Entry("reads a phone number without requiring a terminal", "+91 91234-56789\n", "+91 91234-56789", ""),
		Entry("reports input errors", "", "", "failed to read Apple ID: failed to read input: EOF"),
	)

	Describe("2FA code handling", func() {
		setupPromptStreams := func(input string) *os.File {
			dir := GinkgoT().TempDir()
			inputPath := filepath.Join(dir, "stdin")
			Expect(os.WriteFile(inputPath, []byte(input), 0o600)).To(Succeed())

			stdin, err := os.Open(inputPath)
			Expect(err).NotTo(HaveOccurred())
			DeferCleanup(stdin.Close)

			stderr, err := os.Create(filepath.Join(dir, "stderr"))
			Expect(err).NotTo(HaveOccurred())
			DeferCleanup(stderr.Close)

			previousStdin, previousStderr := os.Stdin, os.Stderr
			os.Stdin, os.Stderr = stdin, stderr
			DeferCleanup(func() { os.Stdin, os.Stderr = previousStdin, previousStderr })

			return stderr
		}

		It("allows three 2FA code attempts interactively after a challenge", func() {
			stderr := setupPromptStreams("1\n111111\n222222\n333333\n")
			store.loginErrors = []error{
				appstore.ErrAuthCodeRequired,
				appstore.ErrInvalidAuthCode,
				appstore.ErrInvalidCredentials,
				nil,
			}

			cmd := loginCmd()
			cmd.SetContext(context.WithValue(context.Background(), interactiveKey, true))
			cmd.SetArgs([]string{"--email", "user@example.com", "--password", "secret"})
			cmd.SilenceErrors = true
			cmd.SilenceUsage = true

			Expect(cmd.Execute()).To(Succeed())
			Expect(store.loginCalls).To(Equal(4))
			Expect(store.inputs).To(Equal([]appstore.LoginInput{
				{Email: "user@example.com", Password: "secret", AuthCode: ""},
				{Email: "user@example.com", Password: "secret", AuthCode: "111111"},
				{Email: "user@example.com", Password: "secret", AuthCode: "222222"},
				{Email: "user@example.com", Password: "secret", AuthCode: "333333"},
			}))

			prompt, err := os.ReadFile(stderr.Name())
			Expect(err).NotTo(HaveOccurred())
			Expect(string(prompt)).To(HaveSuffix("enter 2FA code: invalid 2FA code, please try again: invalid 2FA code, please try again: "))
			Expect(strings.Count(string(prompt), "Apple requires two-factor authentication:")).To(Equal(1))
		})

		It("stops after three failed 2FA code entries", func() {
			stderr := setupPromptStreams("1\n111111\n222222\n333333\n444444\n")
			store.loginErrors = []error{
				appstore.ErrAuthCodeRequired,
				appstore.ErrInvalidAuthCode,
				appstore.ErrInvalidAuthCode,
				appstore.ErrInvalidAuthCode,
			}

			cmd := loginCmd()
			cmd.SetContext(context.WithValue(context.Background(), interactiveKey, true))
			cmd.SetArgs([]string{"--email", "user@example.com", "--password", "secret"})
			cmd.SilenceErrors = true
			cmd.SilenceUsage = true

			err := cmd.Execute()
			Expect(errors.Is(err, appstore.ErrInvalidAuthCode)).To(BeTrue())
			Expect(store.loginCalls).To(Equal(4))

			prompt, readErr := os.ReadFile(stderr.Name())
			Expect(readErr).NotTo(HaveOccurred())
			Expect(string(prompt)).To(HaveSuffix("enter 2FA code: invalid 2FA code, please try again: invalid 2FA code, please try again: "))
			Expect(strings.Count(string(prompt), "Apple requires two-factor authentication:")).To(Equal(1))
		})

		It("re-prompts interactively when a supplied --auth-code is invalid", func() {
			stderr := setupPromptStreams("222222\n333333\nlater input\n")
			store.loginErrors = []error{
				appstore.ErrInvalidAuthCode,
				appstore.ErrInvalidAuthCode,
				nil,
			}

			cmd := loginCmd()
			cmd.SetContext(context.WithValue(context.Background(), interactiveKey, true))
			cmd.SetArgs([]string{"--email", "user@example.com", "--password", "secret", "--auth-code", "111111"})
			cmd.SilenceErrors = true
			cmd.SilenceUsage = true

			Expect(cmd.Execute()).To(Succeed())
			Expect(store.loginCalls).To(Equal(3))
			Expect(store.inputs).To(Equal([]appstore.LoginInput{
				{Email: "user@example.com", Password: "secret", AuthCode: "111111"},
				{Email: "user@example.com", Password: "secret", AuthCode: "222222"},
				{Email: "user@example.com", Password: "secret", AuthCode: "333333"},
			}))

			prompt, err := os.ReadFile(stderr.Name())
			Expect(err).NotTo(HaveOccurred())
			Expect(string(prompt)).To(Equal("invalid 2FA code, please try again: invalid 2FA code, please try again: "))
			rest, err := io.ReadAll(os.Stdin)
			Expect(err).NotTo(HaveOccurred())
			Expect(string(rest)).To(Equal("later input\n"))
		})

		DescribeTable("does not ask for delivery when a code is supplied", func(interactive bool) {
			stderr := setupPromptStreams("2\nlater input\n")
			cmd := loginCmd()
			cmd.SetContext(context.WithValue(context.Background(), interactiveKey, interactive))
			cmd.SetArgs([]string{"--email", "user@example.test", "--password", "secret", "--auth-code", "123456"})

			Expect(cmd.Execute()).To(Succeed())
			Expect(store.loginCalls).To(Equal(1))
			Expect(store.input).To(Equal(appstore.LoginInput{Email: "user@example.test", Password: "secret", AuthCode: "123456"}))
			prompt, err := os.ReadFile(stderr.Name())
			Expect(err).NotTo(HaveOccurred())
			Expect(string(prompt)).To(BeEmpty())
			rest, err := io.ReadAll(os.Stdin)
			Expect(err).NotTo(HaveOccurred())
			Expect(string(rest)).To(Equal("2\nlater input\n"))
		},
			Entry("interactive", true),
			Entry("non-interactive", false),
		)

		It("retries a supplied code after a challenge without asking for delivery", func() {
			stderr := setupPromptStreams("222222\n333333\nlater input\n")
			store.loginErrors = []error{
				appstore.ErrAuthCodeRequired,
				appstore.ErrInvalidCredentials,
				nil,
			}
			cmd := loginCmd()
			cmd.SetContext(context.WithValue(context.Background(), interactiveKey, true))
			cmd.SetArgs([]string{"--email", "user@example.test", "--password", "secret", "--auth-code", "111111"})
			cmd.SilenceErrors, cmd.SilenceUsage = true, true

			Expect(cmd.Execute()).To(Succeed())
			Expect(store.loginCalls).To(Equal(3))
			Expect(store.inputs).To(Equal([]appstore.LoginInput{
				{Email: "user@example.test", Password: "secret", AuthCode: "111111"},
				{Email: "user@example.test", Password: "secret", AuthCode: "222222"},
				{Email: "user@example.test", Password: "secret", AuthCode: "333333"},
			}))
			prompt, err := os.ReadFile(stderr.Name())
			Expect(err).NotTo(HaveOccurred())
			Expect(string(prompt)).To(Equal("enter 2FA code: invalid 2FA code, please try again: "))
			rest, err := io.ReadAll(os.Stdin)
			Expect(err).NotTo(HaveOccurred())
			Expect(string(rest)).To(Equal("later input\n"))
		})

		DescribeTable("does not re-prompt for a 2FA code on invalid credentials before a challenge", func(args []string) {
			stderr := setupPromptStreams("123456\n")
			store.loginErrors = []error{appstore.ErrInvalidCredentials}

			cmd := loginCmd()
			cmd.SetContext(context.WithValue(context.Background(), interactiveKey, true))
			cmd.SetArgs(args)
			cmd.SilenceErrors = true
			cmd.SilenceUsage = true

			err := cmd.Execute()
			Expect(errors.Is(err, appstore.ErrInvalidCredentials)).To(BeTrue())
			Expect(store.loginCalls).To(Equal(1))

			prompt, readErr := os.ReadFile(stderr.Name())
			Expect(readErr).NotTo(HaveOccurred())
			Expect(string(prompt)).To(BeEmpty())
		},
			Entry("without auth code", []string{"--email", "user@example.com", "--password", "wrong"}),
			Entry("with supplied auth code", []string{"--email", "user@example.com", "--password", "wrong", "--auth-code", "111111"}),
		)

		It("returns an error in non-interactive mode when the auth code is invalid", func() {
			store.loginErrors = []error{appstore.ErrInvalidAuthCode}

			cmd := loginCmd()
			cmd.SetContext(context.WithValue(context.Background(), interactiveKey, false))
			cmd.SetArgs([]string{"--email", "user@example.com", "--password", "secret", "--auth-code", "111111"})
			cmd.SilenceErrors = true
			cmd.SilenceUsage = true

			err := cmd.Execute()
			Expect(errors.Is(err, appstore.ErrInvalidAuthCode)).To(BeTrue())
			Expect(store.loginCalls).To(Equal(1))
		})

		It("returns a challenge error in non-interactive mode", func() {
			stderr := setupPromptStreams("2\nlater input\n")
			store.loginErrors = []error{appstore.ErrAuthCodeRequired}

			cmd := loginCmd()
			cmd.SetContext(context.WithValue(context.Background(), interactiveKey, false))
			cmd.SetArgs([]string{"--email", "user@example.com", "--password", "secret"})
			cmd.SilenceErrors = true
			cmd.SilenceUsage = true

			Expect(cmd.Execute()).To(MatchError(appstore.ErrAuthCodeRequired))
			Expect(store.loginCalls).To(Equal(1))
			Expect(store.input.TwoFactor).To(BeNil())
			prompt, err := os.ReadFile(stderr.Name())
			Expect(err).NotTo(HaveOccurred())
			Expect(string(prompt)).To(BeEmpty())
			rest, err := io.ReadAll(os.Stdin)
			Expect(err).NotTo(HaveOccurred())
			Expect(string(rest)).To(Equal("2\nlater input\n"))
		})

		It("reports read errors during 2FA re-prompting", func() {
			setupPromptStreams("1\n")
			store.loginErrors = []error{appstore.ErrAuthCodeRequired}

			cmd := loginCmd()
			cmd.SetContext(context.WithValue(context.Background(), interactiveKey, true))
			cmd.SetArgs([]string{"--email", "user@example.com", "--password", "secret"})
			cmd.SilenceErrors = true
			cmd.SilenceUsage = true

			Expect(cmd.Execute()).To(MatchError("failed to read auth code: failed to read input: EOF"))
			Expect(store.loginCalls).To(Equal(1))
		})

		DescribeTable("dispatches selectable 2FA callbacks without consuming later input", func(selection string, expectedIndex int) {
			stderr := setupPromptStreams("2\n" + selection + "\n123456\nlater input\n")
			store.loginFunc = func(input appstore.LoginInput) (appstore.LoginOutput, error) {
				if store.loginCalls == 1 {
					Expect(input).To(Equal(appstore.LoginInput{Email: "user@example.test", Password: "secret"}))
					return appstore.LoginOutput{}, appstore.ErrAuthCodeRequired
				}
				Expect(store.loginCalls).To(Equal(2))
				Expect(input.Email).To(Equal("user@example.test"))
				Expect(input.Password).To(Equal("secret"))
				Expect(input.AuthCode).To(BeEmpty())
				Expect(input.TwoFactor).NotTo(BeNil())
				index, err := input.TwoFactor.Select([]appstore.TwoFactorMethod{
					{Label: "SMS ***12"}, {Label: "Phone call ***34"},
				})
				Expect(err).NotTo(HaveOccurred())
				Expect(index).To(Equal(expectedIndex))
				code, err := input.TwoFactor.Code()
				Expect(err).NotTo(HaveOccurred())
				Expect(code).To(Equal("123456"))
				return appstore.LoginOutput{}, nil
			}

			cmd := loginCmd()
			cmd.SetContext(context.WithValue(context.Background(), interactiveKey, true))
			cmd.SetArgs([]string{"--email", "user@example.test", "--password", "secret"})

			Expect(cmd.Execute()).To(Succeed())
			Expect(store.loginCalls).To(Equal(2))
			rest, err := io.ReadAll(os.Stdin)
			Expect(err).NotTo(HaveOccurred())
			Expect(string(rest)).To(Equal("later input\n"))
			prompt, err := os.ReadFile(stderr.Name())
			Expect(err).NotTo(HaveOccurred())
			Expect(string(prompt)).To(ContainSubstring("1. SMS ***12\n  2. Phone call ***34\n"))
			Expect(string(prompt)).To(HaveSuffix("enter 2FA code for the selected destination: "))
			Expect(strings.Count(string(prompt), "Apple requires two-factor authentication:")).To(Equal(1))
		},
			Entry("SMS", "1", 0),
			Entry("phone call", "2", 1),
		)

		It("does not restart login when the delivery choice is cancelled", func() {
			stderr := setupPromptStreams("q\nlater input\n")
			store.loginErrors = []error{appstore.ErrAuthCodeRequired}
			cmd := loginCmd()
			cmd.SetContext(context.WithValue(context.Background(), interactiveKey, true))
			cmd.SetArgs([]string{"--email", "user@example.test", "--password", "secret"})
			cmd.SilenceErrors, cmd.SilenceUsage = true, true

			Expect(cmd.Execute()).To(MatchError("2FA selection cancelled"))
			Expect(store.loginCalls).To(Equal(1))
			rest, err := io.ReadAll(os.Stdin)
			Expect(err).NotTo(HaveOccurred())
			Expect(string(rest)).To(Equal("later input\n"))
			prompt, err := os.ReadFile(stderr.Name())
			Expect(err).NotTo(HaveOccurred())
			Expect(string(prompt)).NotTo(ContainSubstring("Choose Apple 2FA delivery:"))
			Expect(string(prompt)).NotTo(ContainSubstring("enter 2FA code"))
		})

		DescribeTable("does not restart authentication after selected delivery fails", func(failure error) {
			stderr := setupPromptStreams("2\n1\nlater input\n")
			store.loginFunc = func(input appstore.LoginInput) (appstore.LoginOutput, error) {
				if store.loginCalls == 1 {
					return appstore.LoginOutput{}, appstore.ErrAuthCodeRequired
				}
				Expect(store.loginCalls).To(Equal(2))
				Expect(input.TwoFactor).NotTo(BeNil())
				index, err := input.TwoFactor.Select([]appstore.TwoFactorMethod{{Label: "SMS ***12"}})
				Expect(err).NotTo(HaveOccurred())
				Expect(index).To(BeZero())
				return appstore.LoginOutput{}, failure
			}
			cmd := loginCmd()
			cmd.SetContext(context.WithValue(context.Background(), interactiveKey, true))
			cmd.SetArgs([]string{"--email", "user@example.com", "--password", "secret"})
			Expect(cmd.Execute()).To(MatchError(failure))
			Expect(store.loginCalls).To(Equal(2))
			Expect(store.input.TwoFactor).NotTo(BeNil())
			Expect(store.input.AuthCode).To(BeEmpty())
			rest, err := io.ReadAll(os.Stdin)
			Expect(err).NotTo(HaveOccurred())
			Expect(string(rest)).To(Equal("later input\n"))
			prompt, err := os.ReadFile(stderr.Name())
			Expect(err).NotTo(HaveOccurred())
			Expect(strings.Count(string(prompt), "Apple requires two-factor authentication:")).To(Equal(1))
			Expect(string(prompt)).NotTo(ContainSubstring("enter 2FA code:"))
		},
			Entry("cancelled delivery", errors.New("delivery cancelled")),
			Entry("invalid verification code", appstore.ErrInvalidAuthCode),
		)
	})
	DescribeTable("handles the explicit 2FA menu", func(input string, interactive, delivery bool, expectedCode string) {
		store.loginErrors = []error{appstore.ErrAuthCodeRequired}
		dir := GinkgoT().TempDir()
		path := filepath.Join(dir, "stdin")
		Expect(os.WriteFile(path, []byte(input), 0o600)).To(Succeed())
		stdin, err := os.Open(path)
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(stdin.Close)
		stderr, err := os.Create(filepath.Join(dir, "stderr"))
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(stderr.Close)
		oldIn, oldErr := os.Stdin, os.Stderr
		os.Stdin, os.Stderr = stdin, stderr
		DeferCleanup(func() { os.Stdin, os.Stderr = oldIn, oldErr })
		cmd := loginCmd()
		cmd.SilenceErrors, cmd.SilenceUsage = true, true
		cmd.SetContext(context.WithValue(context.Background(), interactiveKey, interactive))
		cmd.SetArgs([]string{"--email", "test@example.test", "--password", "secret"})
		err = cmd.Execute()
		if !interactive {
			Expect(err).To(MatchError(appstore.ErrAuthCodeRequired))
			Expect(store.loginCalls).To(Equal(1))
		} else {
			Expect(err).NotTo(HaveOccurred())
			Expect(store.loginCalls).To(Equal(2))
			Expect(store.input.TwoFactor != nil).To(Equal(delivery))
			Expect(store.input.AuthCode).To(Equal(expectedCode))
		}
	},
		Entry("existing code", "1\n123456\n", true, false, "123456"),
		Entry("select delivery", "2\n", true, true, ""),
		Entry("noninteractive challenge is failure", "", false, false, ""),
	)
})

type fakeLoginAppStore struct {
	appstore.AppStore
	input       appstore.LoginInput
	inputs      []appstore.LoginInput
	loginCalls  int
	loginErrors []error
	loginFunc   func(appstore.LoginInput) (appstore.LoginOutput, error)
}

func (f *fakeLoginAppStore) Login(input appstore.LoginInput) (appstore.LoginOutput, error) {
	f.input = input
	f.inputs = append(f.inputs, input)
	f.loginCalls++
	if f.loginFunc != nil {
		return f.loginFunc(input)
	}
	if f.loginCalls <= len(f.loginErrors) {
		return appstore.LoginOutput{}, f.loginErrors[f.loginCalls-1]
	}

	return appstore.LoginOutput{}, nil
}
