//nolint:goconst
package e2e_test

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/go-jose/go-jose/v4/jwt"
	resty "github.com/go-resty/resty/v2"
	"github.com/gogatekeeper/gatekeeper/pkg/constant"
	"github.com/gogatekeeper/gatekeeper/pkg/encryption"
	"github.com/gogatekeeper/gatekeeper/pkg/proxy/models"
	"github.com/gogatekeeper/gatekeeper/pkg/proxy/session"
	testsuite_test "github.com/gogatekeeper/gatekeeper/pkg/testsuite"
	"github.com/gogatekeeper/gatekeeper/pkg/utils"
	. "github.com/onsi/ginkgo/v2" //nolint:revive //we want to use it for ginkgo
	. "github.com/onsi/gomega"    //nolint:revive //we want to use it for gomega
	"github.com/pquerna/otp/totp"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
	"golang.org/x/sync/errgroup"
)

var _ = Describe("NoRedirects Simple login/logout", func() {
	var (
		portNum      string
		proxyAddress string
		server       *http.Server
	)

	errGroup, _ := errgroup.WithContext(context.Background())

	AfterEach(func() {
		if server != nil {
			err := server.Shutdown(context.Background())
			Expect(err).NotTo(HaveOccurred())
		}

		if errGroup != nil {
			err := errGroup.Wait()
			Expect(err).NotTo(HaveOccurred())
		}
	})

	BeforeEach(func() {
		var (
			err             error
			upstreamSvcPort string
		)

		server, upstreamSvcPort = startAndWaitTestUpstream(errGroup, false, false, false)
		portNum, err = generateRandomPort()
		Expect(err).NotTo(HaveOccurred())

		proxyAddress = localURI + portNum

		proxyArgs := []string{
			"--discovery-url=" + idpRealmURI,
			"--openid-provider-timeout=300s",
			"--tls-openid-provider-ca-certificate=" + tlsCaCertificate,
			"--tls-openid-provider-client-certificate=" + tlsCertificate,
			"--tls-openid-provider-client-private-key=" + tlsPrivateKey,
			"--listen=" + allInterfaces + portNum,
			"--client-id=" + testClient,
			"--client-secret=" + testClientSecret,
			"--upstream-url=" + localURI + upstreamSvcPort,
			"--no-redirects=true",
			"--enable-default-deny=false",
			"--enable-default-deny-strict=false",
			"--resources=uri=/*|roles=uma_authorization,offline_access",
			"--skip-access-token-clientid-check=true",
			"--skip-access-token-issuer-check=true",
			"--openid-provider-retry-count=30",
			"--enable-encrypted-token=false",
			"--enable-pkce=false",
			"--tls-cert=" + tlsCertificate,
			"--tls-private-key=" + tlsPrivateKey,
			"--upstream-ca=" + tlsCaCertificate,
			"--max-body-size=1500",
		}

		osArgs := make([]string, 0, 1+len(proxyArgs))
		osArgs = append(osArgs, os.Args[0])
		osArgs = append(osArgs, proxyArgs...)
		startAndWait(portNum, osArgs)
	})

	When("Performing standard login", func() {
		It(
			"should login with service account and logout successfully",
			Label("api_flow"),
			Label("basic_case"),
			func(ctx context.Context) {
				conf := &clientcredentials.Config{
					ClientID:     testClient,
					ClientSecret: testClientSecret,
					Scopes:       []string{"email", "openid"},
					TokenURL:     idpRealmURI + constant.IdpTokenURI,
				}

				rClient := resty.New()
				tlsConf := &tls.Config{
					RootCAs:    caPool,
					MinVersion: tls.VersionTLS13,
				}
				hClient := rClient.SetTLSClientConfig(tlsConf).GetClient()
				oidcLibCtx := context.WithValue(ctx, oauth2.HTTPClient, hClient)

				respToken, err := conf.Token(oidcLibCtx)
				Expect(err).NotTo(HaveOccurred())

				rClient = resty.New()
				rClient.SetTLSClientConfig(tlsConf)

				request := rClient.SetRedirectPolicy(
					resty.NoRedirectPolicy(),
				).R().SetAuthToken(respToken.AccessToken)
				resp, err := request.Get(proxyAddress)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))

				dialer := tls.Dialer{
					Config: &tls.Config{
						ServerName: "localhost",
						RootCAs:    caPool,
						MinVersion: tls.VersionTLS13,
					},
				}

				tlsConn, err := dialer.DialContext(ctx, "tcp", "localhost:"+portNum)
				Expect(err).NotTo(HaveOccurred())

				smugReq := "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 41\r\n" +
					"Authorization: Bearer " + respToken.AccessToken + "\r\n" +
					"Transfer-Encoding: chunked\r\n0\r\nGET /protectedresource.html HTTP/1.1\r\nr\n"

				_, err = tlsConn.Write([]byte(smugReq))
				Expect(err).NotTo(HaveOccurred())

				buf := make([]byte, 20)
				_, err = tlsConn.Read(buf)

				respBody := string(buf)

				Expect(err).NotTo(HaveOccurred())
				Expect(respBody).To(ContainSubstring("400"))

				tlsConn.Close()

				rClient = resty.New()
				rClient.SetTLSClientConfig(tlsConf)

				request = rClient.R().SetAuthToken(respToken.AccessToken)
				resp, err = request.Get(proxyAddress + logoutURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
			},
		)
	})
})

var _ = Describe("Code Flow login/logout", func() {
	var (
		portNum      string
		proxyAddress string
		server       *http.Server
	)

	errGroup, _ := errgroup.WithContext(context.Background())

	AfterEach(func() {
		if server != nil {
			err := server.Shutdown(context.Background())
			Expect(err).NotTo(HaveOccurred())
		}

		if errGroup != nil {
			err := errGroup.Wait()
			Expect(err).NotTo(HaveOccurred())
		}
	})

	BeforeEach(func() {
		var (
			err             error
			upstreamSvcPort string
		)

		server, upstreamSvcPort = startAndWaitTestUpstream(errGroup, false, false, false)
		portNum, err = generateRandomPort()
		Expect(err).NotTo(HaveOccurred())

		proxyAddress = localURI + portNum

		proxyArgs := []string{
			"--discovery-url=" + idpRealmURI,
			"--openid-provider-timeout=300s",
			"--tls-openid-provider-ca-certificate=" + tlsCaCertificate,
			"--tls-openid-provider-client-certificate=" + tlsCertificate,
			"--tls-openid-provider-client-private-key=" + tlsPrivateKey,
			"--listen=" + allInterfaces + portNum,
			"--client-id=" + testClient,
			"--client-secret=" + testClientSecret,
			"--upstream-url=" + localURI + upstreamSvcPort,
			"--no-redirects=false",
			"--skip-access-token-clientid-check=true",
			"--skip-access-token-issuer-check=true",
			"--enable-idp-session-check=false",
			"--enable-default-deny=false",
			"--enable-default-deny-strict=false",
			"--resources=uri=/*|roles=uma_authorization,offline_access",
			"--resources=uri=/deny*|methods=POST|deny=true",
			"--resources=uri=/deny*|methods=GET|roles=uma_authorization,offline_access",
			"--resources=uri=/deny/not*|roles=uma_authorization,offline_access",
			"--openid-provider-retry-count=30",
			"--enable-refresh-tokens=true",
			"--encryption-key=" + testKey,
			"--secure-cookie=false",
			"--post-login-redirect-path=" + postLoginRedirectPath,
			"--enable-register-handler=true",
			"--enable-encrypted-token=false",
			"--enable-id-token-claims=true",
			"--enable-id-token-cookie=true",
			"--enable-user-info-claims=true",
			"--add-claims=email_verified",
			"--add-claims=email",
			"--enable-pkce=false",
			"--tls-cert=" + tlsCertificate,
			"--tls-private-key=" + tlsPrivateKey,
			"--upstream-ca=" + tlsCaCertificate,
			"--verbose=true",
		}

		osArgs := make([]string, 0, 1+len(proxyArgs))
		osArgs = append(osArgs, os.Args[0])
		osArgs = append(osArgs, proxyArgs...)
		startAndWait(portNum, osArgs)
	})

	When("Performing standard login", func() {
		It(
			"should login with user/password and logout successfully",
			Label("code_flow"),
			Label("basic_case"),
			func(_ context.Context) {
				var (
					err               error
					accessCookieLogin string
					idCookieLogin     string
				)

				rClient := resty.New()
				rClient.SetTLSClientConfig(&tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS13})
				resp := codeFlowLogin(rClient, proxyAddress, http.StatusOK, testUser, testPass)
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body := resp.Body()
				Expect(strings.Contains(string(body), postLoginRedirectPath)).To(BeTrue())

				jarURI, err := url.Parse(proxyAddress)
				Expect(err).NotTo(HaveOccurred())

				cookiesLogin := rClient.GetClient().Jar.Cookies(jarURI)

				for _, cook := range cookiesLogin {
					if cook.Name == constant.AccessCookie {
						accessCookieLogin = cook.Value
					}

					if cook.Name == constant.IDTokenCookie {
						idCookieLogin = cook.Value
					}
				}

				time.Sleep(testAccessTokenExp)

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(err).NotTo(HaveOccurred())

				cookiesAfterRefresh := rClient.GetClient().Jar.Cookies(jarURI)

				var (
					accessCookieAfterRefresh string
					idCookieAfterRefresh     string
					testCookie               string
				)

				for _, cook := range cookiesAfterRefresh {
					if cook.Name == constant.AccessCookie {
						accessCookieAfterRefresh = cook.Value
					}

					if cook.Name == constant.IDTokenCookie {
						idCookieAfterRefresh = cook.Value
					}

					if cook.Name == testCookieValue {
						testCookie = cook.Value
					}
				}

				Expect(testCookie).To(Equal("test_value"))

				_, err = jwt.ParseSigned(accessCookieAfterRefresh, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())

				_, err = jwt.ParseSigned(idCookieAfterRefresh, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())
				Expect(accessCookieLogin).NotTo(Equal(accessCookieAfterRefresh))
				Expect(idCookieLogin).NotTo(Equal(idCookieAfterRefresh))

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()

				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(body).To(ContainSubstring(`"X-Auth-Email-Verified":["true"]`))
				Expect(body).To(ContainSubstring(`"X-Auth-Email":["somebody@somewhere.com"]`))

				resp, err = rClient.R().Get(proxyAddress + "/deny/not/me")
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()
				By(string(body))
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(strings.Contains(string(body), "/deny/not/me")).To(BeTrue())
				Expect(body).To(ContainSubstring(`"X-Auth-Email-Verified":["true"]`))
				Expect(body).To(ContainSubstring(`"X-Auth-Email":["somebody@somewhere.com"]`))

				resp, err = rClient.R().Get(proxyAddress + "/deny/get")
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()
				By(string(body))
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(strings.Contains(string(body), "/deny/get")).To(BeTrue())
				Expect(body).To(ContainSubstring(`"X-Auth-Email-Verified":["true"]`))
				Expect(body).To(ContainSubstring(`"X-Auth-Email":["somebody@somewhere.com"]`))

				resp, err = rClient.R().Post(proxyAddress + "/deny/post")
				Expect(err).NotTo(HaveOccurred())

				body = resp.Body()
				By(string(body))
				Expect(resp.StatusCode()).To(Equal(http.StatusForbidden))
				Expect(strings.Contains(string(body), "")).To(BeTrue())

				resp, err = rClient.R().Get(proxyAddress + logoutURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))

				rClient.SetRedirectPolicy(resty.NoRedirectPolicy())
				resp, _ = rClient.R().Get(proxyAddress)
				Expect(resp.StatusCode()).To(Equal(http.StatusSeeOther))
			},
		)
	})

	When("Using forged expired access token with valid refresh token", func() {
		It(
			"should be forbidden",
			Label("code_flow"),
			Label("forged_access_token"),
			Label("attack"),
			func(_ context.Context) {
				var err error

				rClient := resty.New()
				rClient.SetTLSClientConfig(&tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS13})
				resp := codeFlowLogin(rClient, proxyAddress, http.StatusOK, testUser, testPass)
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body := resp.Body()
				Expect(strings.Contains(string(body), postLoginRedirectPath)).To(BeTrue())

				jarURI, err := url.Parse(proxyAddress)
				Expect(err).NotTo(HaveOccurred())

				cookiesLogin := rClient.GetClient().Jar.Cookies(jarURI)

				tok := testsuite_test.NewTestToken("example")
				tok.SetExpiration(time.Now().Add(-5 * time.Minute))
				unsignedToken, err := tok.GetUnsignedToken()
				Expect(err).NotTo(HaveOccurred())

				badlySignedToken := unsignedToken + testsuite_test.FakeSignature

				for _, cook := range cookiesLogin {
					if cook.Name == constant.AccessCookie {
						cook.Value = badlySignedToken
					}
				}

				rClient.GetClient().Jar.SetCookies(jarURI, cookiesLogin)
				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(strings.Contains(string(body), anyURI)).To(BeFalse())
				Expect(resp.StatusCode()).To(Equal(http.StatusForbidden))

				resp, err = rClient.R().Get(proxyAddress + logoutURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.StatusCode()).To(Equal(http.StatusForbidden))
			},
		)
	})

	When("Performing registration", func() {
		It(
			"should register/login and logout successfully",
			Label("code_flow"),
			Label("register_case"),
			func(_ context.Context) {
				var err error

				rClient := resty.New()
				rClient.SetTLSClientConfig(&tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS13})

				reqAddress := proxyAddress + registerURI
				resp := registerLogin(rClient, reqAddress, http.StatusOK, testRegisterUser, testRegisterPass)
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body := resp.Body()

				Expect(strings.Contains(string(body), postLoginRedirectPath)).To(BeTrue())

				jarURI, err := url.Parse(proxyAddress)
				Expect(err).NotTo(HaveOccurred())

				cookiesLogin := rClient.GetClient().Jar.Cookies(jarURI)

				var accessCookieLogin string

				for _, cook := range cookiesLogin {
					if cook.Name == constant.AccessCookie {
						accessCookieLogin = cook.Value
					}
				}

				time.Sleep(testAccessTokenExp)

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(err).NotTo(HaveOccurred())

				cookiesAfterRefresh := rClient.GetClient().Jar.Cookies(jarURI)

				var accessCookieAfterRefresh string

				for _, cook := range cookiesAfterRefresh {
					if cook.Name == constant.AccessCookie {
						accessCookieAfterRefresh = cook.Value
					}
				}

				_, err = jwt.ParseSigned(accessCookieAfterRefresh, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())
				Expect(accessCookieLogin).NotTo(Equal(accessCookieAfterRefresh))

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))

				resp, err = rClient.R().Get(proxyAddress + logoutURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))

				rClient.SetRedirectPolicy(resty.NoRedirectPolicy())
				resp, _ = rClient.R().Get(proxyAddress)
				Expect(resp.StatusCode()).To(Equal(http.StatusSeeOther))
			},
		)
	})

	When("Performing login and refresh, changing access token length and chunks", func() {
		It(
			"should login with user/password and logout successfully",
			Label("code_flow"),
			Label("access_token_chunks"),
			func(_ context.Context) {
				var err error

				tokResp := &models.TokenResponse{}

				kClient := resty.New()
				kClient.SetTLSClientConfig(&tls.Config{InsecureSkipVerify: true}) //nolint:gosec
				kClient.SetRedirectPolicy(resty.NoRedirectPolicy())
				kClient.FormData.Add("username", adminUser)
				kClient.FormData.Add("password", adminPass)
				kClient.FormData.Add("client_id", adminClient)
				kClient.FormData.Add("grant_type", "password")

				resp, err := kClient.R().Post(adminTokenURI)
				Expect(err).NotTo(HaveOccurred())

				body := resp.Body()
				err = json.Unmarshal(body, tokResp)
				Expect(err).NotTo(HaveOccurred())

				chunkUser := "bob"
				chunkPass := "tempPassword456"
				user := &KUser{
					Username:      chunkUser,
					Email:         "bob@example.com",
					EmailVerified: true,
					Enabled:       true,
					FirstName:     "Bob",
					LastName:      "Smith",
					Credentials: []KCreds{
						{
							Type:      "password",
							Value:     chunkPass,
							Temporary: false,
						},
					},
				}

				kClient = resty.New()
				kClient.SetTLSClientConfig(&tls.Config{InsecureSkipVerify: true}) //nolint:gosec
				kClient.SetRedirectPolicy(resty.NoRedirectPolicy())
				kResp, kErr := kClient.R().
					ForceContentType("application/json").
					SetAuthToken(tokResp.AccessToken).
					SetBody(user).
					Post(usersIdpURI)
				Expect(kErr).NotTo(HaveOccurred())
				Expect(kResp.StatusCode()).To(BeElementOf(http.StatusCreated, http.StatusConflict))

				userInfo := make([]*KUser, 0)
				kResp, kErr = kClient.R().
					ForceContentType("application/json").
					SetAuthToken(tokResp.AccessToken).
					SetResult(&userInfo).
					Get(usersIdpURI + "?username=" + chunkUser)
				Expect(kResp.StatusCode()).To(Equal(http.StatusOK))
				Expect(kErr).NotTo(HaveOccurred())

				type KGroup struct {
					ID string `json:"id"`
				}

				userID := userInfo[0].ID
				groupInfo := make([]*KGroup, 0)
				groups := make([]string, 0, 100)

				groupNameBase := "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
				for idx := range 100 {
					groupName := fmt.Sprintf("%s%d", groupNameBase, idx)

					kResp, kErr := kClient.R().
						ForceContentType("application/json").
						SetAuthToken(tokResp.AccessToken).
						SetBody(map[string]string{"name": groupName}).
						Post(groupsIdpURI)
					Expect(kErr).NotTo(HaveOccurred())
					Expect(kResp.StatusCode()).To(BeElementOf(http.StatusCreated, http.StatusConflict))

					kResp, kErr = kClient.R().
						ForceContentType("application/json").
						SetAuthToken(tokResp.AccessToken).
						SetResult(&groupInfo).
						Get(groupsIdpURI + "?search=" + groupName)
					Expect(kErr).NotTo(HaveOccurred())
					Expect(kResp.StatusCode()).To(Equal(http.StatusOK))

					groups = append(groups, groupInfo[0].ID)
				}

				for _, groupID := range groups {
					kResp, kErr = kClient.R().
						ForceContentType("application/json").
						SetAuthToken(tokResp.AccessToken).
						Put(usersIdpURI + fmt.Sprintf("/%s/groups/%s", userID, groupID))
					Expect(kErr).NotTo(HaveOccurred())
					Expect(kResp.StatusCode()).To(Equal(http.StatusNoContent))
				}

				rClient := resty.New()
				rClient.SetTLSClientConfig(&tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS13})
				resp = codeFlowLogin(rClient, proxyAddress, http.StatusOK, chunkUser, chunkPass)
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()
				Expect(strings.Contains(string(body), postLoginRedirectPath)).To(BeTrue())

				jarURI, err := url.Parse(proxyAddress)
				Expect(err).NotTo(HaveOccurred())

				cookiesLogin := rClient.GetClient().Jar.Cookies(jarURI)
				accessChunks := 0

				for _, cook := range cookiesLogin {
					if strings.Contains(cook.Name, constant.AccessCookie) {
						accessChunks++
					}
				}

				Expect(accessChunks).To(Equal(2))

				time.Sleep(testAccessTokenExp)

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(err).NotTo(HaveOccurred())

				for _, groupID := range groups {
					kResp, kErr = kClient.R().
						ForceContentType("application/json").
						SetAuthToken(tokResp.AccessToken).
						Delete(usersIdpURI + fmt.Sprintf("/%s/groups/%s", userID, groupID))
					Expect(kErr).NotTo(HaveOccurred())
					Expect(kResp.StatusCode()).To(Equal(http.StatusNoContent))
				}

				time.Sleep(testAccessTokenExp)

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()

				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(body).To(ContainSubstring(`"X-Auth-Email-Verified":["true"]`))
				Expect(body).To(ContainSubstring(`"X-Auth-Email":["bob@example.com"]`))

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()

				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(body).To(ContainSubstring(`"X-Auth-Email-Verified":["true"]`))
				Expect(body).To(ContainSubstring(`"X-Auth-Email":["bob@example.com"]`))

				for _, groupID := range groups {
					kResp, kErr = kClient.R().
						ForceContentType("application/json").
						SetAuthToken(tokResp.AccessToken).
						Put(usersIdpURI + fmt.Sprintf("/%s/groups/%s", userID, groupID))
					Expect(kErr).NotTo(HaveOccurred())
					Expect(kResp.StatusCode()).To(Equal(http.StatusNoContent))
				}

				time.Sleep(testAccessTokenExp)

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()

				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(body).To(ContainSubstring(`"X-Auth-Email-Verified":["true"]`))
				Expect(body).To(ContainSubstring(`"X-Auth-Email":["bob@example.com"]`))

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()

				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(body).To(ContainSubstring(`"X-Auth-Email-Verified":["true"]`))
				Expect(body).To(ContainSubstring(`"X-Auth-Email":["bob@example.com"]`))

				resp, err = rClient.R().Get(proxyAddress + logoutURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))

				rClient.SetRedirectPolicy(resty.NoRedirectPolicy())
				resp, _ = rClient.R().Get(proxyAddress)
				Expect(resp.StatusCode()).To(Equal(http.StatusSeeOther))
			},
		)
	})
})

var _ = Describe("Code Flow login/logout", func() {
	var (
		portNum      string
		proxyAddress string
		server       *http.Server
	)

	errGroup, _ := errgroup.WithContext(context.Background())

	AfterEach(func() {
		if server != nil {
			err := server.Shutdown(context.Background())
			Expect(err).NotTo(HaveOccurred())
		}

		if errGroup != nil {
			err := errGroup.Wait()
			Expect(err).NotTo(HaveOccurred())
		}
	})

	BeforeEach(func() {
		var (
			err             error
			upstreamSvcPort string
		)

		server, upstreamSvcPort = startAndWaitTestUpstream(errGroup, false, false, false)
		portNum, err = generateRandomPort()
		Expect(err).NotTo(HaveOccurred())

		proxyAddress = localURI + portNum

		proxyArgs := []string{
			"--discovery-url=" + idpRealmURI,
			"--openid-provider-timeout=300s",
			"--tls-openid-provider-ca-certificate=" + tlsCaCertificate,
			"--tls-openid-provider-client-certificate=" + tlsCertificate,
			"--tls-openid-provider-client-private-key=" + tlsPrivateKey,
			"--listen=" + allInterfaces + portNum,
			"--client-id=" + testClient,
			"--client-secret=" + testClientSecret,
			"--upstream-url=" + localURI + upstreamSvcPort,
			"--no-redirects=false",
			"--skip-access-token-clientid-check=true",
			"--skip-access-token-issuer-check=true",
			"--enable-idp-session-check=false",
			"--enable-default-deny=false",
			"--enable-default-deny-strict=false",
			"--resources=uri=/*|roles=uma_authorization,offline_access",
			"--openid-provider-retry-count=30",
			"--enable-refresh-tokens=true",
			"--encryption-key=" + testKey,
			"--secure-cookie=false",
			"--post-login-redirect-path=" + postLoginRedirectPath,
			"--enable-register-handler=true",
			"--enable-encrypted-token=false",
			"--enable-id-token-claims=true",
			"--enable-id-token-cookie=true",
			"--enable-user-info-claims=true",
			"--add-claims=email_verified",
			"--add-claims=email",
			"--enable-pkce=false",
			"--tls-cert=" + tlsCertificate,
			"--tls-private-key=" + tlsPrivateKey,
			"--upstream-ca=" + tlsCaCertificate,
			"--override-destination-headers=true",
			"--verbose=true",
		}

		osArgs := make([]string, 0, 1+len(proxyArgs))
		osArgs = append(osArgs, os.Args[0])
		osArgs = append(osArgs, proxyArgs...)
		startAndWait(portNum, osArgs)
	})

	When("Performing standard login", func() {
		It(
			"should login with user/password and logout successfully",
			Label("code_flow"),
			Label("override_destination_headers"),
			func(_ context.Context) {
				var err error

				rClient := resty.New()
				rClient.SetTLSClientConfig(&tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS13})
				resp := codeFlowLogin(rClient, proxyAddress, http.StatusOK, testUser, testPass)
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body := resp.Body()
				Expect(strings.Contains(string(body), postLoginRedirectPath)).To(BeTrue())

				jarURI, err := url.Parse(proxyAddress)
				Expect(err).NotTo(HaveOccurred())

				cookiesLogin := rClient.GetClient().Jar.Cookies(jarURI)

				var accessCookieLogin string

				for _, cook := range cookiesLogin {
					if cook.Name == constant.AccessCookie {
						accessCookieLogin = cook.Value
					}
				}

				time.Sleep(testAccessTokenExp)

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(err).NotTo(HaveOccurred())

				cookiesAfterRefresh := rClient.GetClient().Jar.Cookies(jarURI)

				var (
					accessCookieAfterRefresh string
					testCookie               string
				)

				for _, cook := range cookiesAfterRefresh {
					if cook.Name == constant.AccessCookie {
						accessCookieAfterRefresh = cook.Value
					}

					if cook.Name == testCookieValue {
						testCookie = cook.Value
					}
				}

				Expect(testCookie).To(Equal("test_value"))

				_, err = jwt.ParseSigned(accessCookieAfterRefresh, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())
				Expect(accessCookieLogin).To(Equal(accessCookieAfterRefresh))

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()

				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(body).To(ContainSubstring(`"X-Auth-Email-Verified":["true"]`))
				Expect(body).To(ContainSubstring(`"X-Auth-Email":["somebody@somewhere.com"]`))

				resp, err = rClient.R().Get(proxyAddress + logoutURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))

				rClient.SetRedirectPolicy(resty.NoRedirectPolicy())
				resp, _ = rClient.R().Get(proxyAddress)
				Expect(resp.StatusCode()).To(Equal(http.StatusSeeOther))
			},
		)
	})
})

var _ = Describe("Code Flow login/logout", func() {
	var (
		portNum      string
		proxyAddress string
		server       *http.Server
	)

	errGroup, _ := errgroup.WithContext(context.Background())

	AfterEach(func() {
		if server != nil {
			err := server.Shutdown(context.Background())
			Expect(err).NotTo(HaveOccurred())
		}

		if errGroup != nil {
			err := errGroup.Wait()
			Expect(err).NotTo(HaveOccurred())
		}
	})

	BeforeEach(func() {
		var (
			err             error
			upstreamSvcPort string
		)

		server, upstreamSvcPort = startAndWaitTestUpstream(errGroup, false, false, false)
		portNum, err = generateRandomPort()
		Expect(err).NotTo(HaveOccurred())

		proxyAddress = localURI + portNum

		proxyArgs := []string{
			"--discovery-url=" + idpRealmURI,
			"--openid-provider-timeout=300s",
			"--tls-openid-provider-ca-certificate=" + tlsCaCertificate,
			"--tls-openid-provider-client-certificate=" + tlsCertificate,
			"--tls-openid-provider-client-private-key=" + tlsPrivateKey,
			"--listen=" + allInterfaces + portNum,
			"--client-id=" + testClient,
			"--client-secret=" + testClientSecret,
			"--upstream-url=" + localURI + upstreamSvcPort,
			"--no-redirects=false",
			"--skip-access-token-clientid-check=true",
			"--skip-access-token-issuer-check=true",
			"--enable-idp-session-check=false",
			"--enable-default-deny=false",
			"--enable-default-deny-strict=false",
			"--resources=uri=/*|roles=uma_authorization,offline_access",
			"--openid-provider-retry-count=30",
			"--enable-refresh-tokens=true",
			"--encryption-key=" + testKey,
			"--secure-cookie=false",
			"--post-login-redirect-path=" + postLoginRedirectPath,
			"--enable-register-handler=true",
			"--enable-encrypted-token=false",
			"--enable-id-token-claims=true",
			"--enable-id-token-cookie=true",
			"--enable-user-info-claims=true",
			"--add-claims=email_verified",
			"--add-claims=email",
			"--enable-pkce=false",
			"--tls-cert=" + tlsCertificate,
			"--tls-private-key=" + tlsPrivateKey,
			"--upstream-ca=" + tlsCaCertificate,
			"--enable-session-cookies=false",
		}

		osArgs := make([]string, 0, 1+len(proxyArgs))
		osArgs = append(osArgs, os.Args[0])
		osArgs = append(osArgs, proxyArgs...)
		startAndWait(portNum, osArgs)
	})

	When("Performing standard login with session cookies disabled", func() {
		It(
			"should login with user/password and logout successfully",
			Label("code_flow"),
			Label("session_cookies_disabled"),
			func(_ context.Context) {
				var err error

				rClient := resty.New()
				rClient.SetTLSClientConfig(&tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS13})
				resp := codeFlowLogin(rClient, proxyAddress, http.StatusOK, testUser, testPass)
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body := resp.Body()
				Expect(strings.Contains(string(body), postLoginRedirectPath)).To(BeTrue())

				jarURI, err := url.Parse(proxyAddress)
				Expect(err).NotTo(HaveOccurred())

				cookiesLogin := rClient.GetClient().Jar.Cookies(jarURI)

				var accessCookieLogin string

				for _, cook := range cookiesLogin {
					if cook.Name == constant.AccessCookie {
						accessCookieLogin = cook.Value
					}
				}

				time.Sleep(testAccessTokenExp)

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(err).NotTo(HaveOccurred())

				cookiesAfterRefresh := resp.Cookies()

				var (
					accessCookieAfterRefresh  *http.Cookie
					refreshCookieAfterRefresh *http.Cookie
					testCookie                string
				)

				for _, cook := range cookiesAfterRefresh {
					if cook.Name == constant.AccessCookie {
						accessCookieAfterRefresh = cook
					}

					if cook.Name == constant.RefreshCookie {
						refreshCookieAfterRefresh = cook
					}

					if cook.Name == testCookieValue {
						testCookie = cook.Value
					}
				}

				Expect(testCookie).To(Equal("test_value"))

				_, err = jwt.ParseSigned(accessCookieAfterRefresh.Value, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())
				Expect(accessCookieLogin).NotTo(Equal(accessCookieAfterRefresh.Value))

				refresh, err := encryption.DecodeText(refreshCookieAfterRefresh.Value, testKey)
				Expect(err).NotTo(HaveOccurred())

				_, err = jwt.ParseSigned(refresh, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())

				Expect(accessCookieAfterRefresh.Expires).To(Equal(refreshCookieAfterRefresh.Expires))

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()
				By(string(body))
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(body).To(ContainSubstring(`"X-Auth-Email-Verified":["true"]`))
				Expect(body).To(ContainSubstring(`"X-Auth-Email":["somebody@somewhere.com"]`))

				resp, err = rClient.R().Get(proxyAddress + logoutURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))

				rClient.SetRedirectPolicy(resty.NoRedirectPolicy())
				resp, _ = rClient.R().Get(proxyAddress)
				Expect(resp.StatusCode()).To(Equal(http.StatusSeeOther))
			},
		)
	})
})

var _ = Describe("Code Flow login/logout mTLS", func() {
	var (
		portNum      string
		proxyAddress string
		server       *http.Server
	)

	errGroup, _ := errgroup.WithContext(context.Background())

	AfterEach(func() {
		if server != nil {
			err := server.Shutdown(context.Background())
			Expect(err).NotTo(HaveOccurred())
		}

		if errGroup != nil {
			err := errGroup.Wait()
			Expect(err).NotTo(HaveOccurred())
		}
	})

	BeforeEach(func() {
		var (
			err             error
			upstreamSvcPort string
		)

		server, upstreamSvcPort = startAndWaitTestUpstream(errGroup, true, false, false)
		portNum, err = generateRandomPort()
		Expect(err).NotTo(HaveOccurred())

		proxyAddress = localURI + portNum

		proxyArgs := []string{
			"--discovery-url=" + idpRealmURI,
			"--openid-provider-timeout=300s",
			"--tls-openid-provider-ca-certificate=" + tlsCaCertificate,
			"--tls-openid-provider-client-certificate=" + tlsCertificate,
			"--tls-openid-provider-client-private-key=" + tlsPrivateKey,
			"--listen=" + allInterfaces + portNum,
			"--client-id=" + testClient,
			"--client-secret=" + testClientSecret,
			"--upstream-url=" + localURI + upstreamSvcPort,
			"--no-redirects=false",
			"--skip-access-token-clientid-check=true",
			"--skip-access-token-issuer-check=true",
			"--enable-idp-session-check=false",
			"--enable-default-deny=false",
			"--enable-default-deny-strict=false",
			"--resources=uri=/*|roles=uma_authorization,offline_access",
			"--openid-provider-retry-count=30",
			"--enable-refresh-tokens=true",
			"--encryption-key=" + testKey,
			"--secure-cookie=false",
			"--post-login-redirect-path=" + postLoginRedirectPath,
			"--enable-register-handler=true",
			"--enable-encrypted-token=false",
			"--enable-pkce=false",
			"--add-claims=email",
			"--tls-cert=" + tlsCertificate,
			"--tls-private-key=" + tlsPrivateKey,
			"--upstream-ca=" + tlsCaCertificate,
			"--tls-client-certificate=" + tlsCertificate,
			"--tls-client-private-key=" + tlsPrivateKey,
			"--tls-client-ca-certificate=" + tlsCaCertificate,
		}

		osArgs := make([]string, 0, 1+len(proxyArgs))
		osArgs = append(osArgs, os.Args[0])
		osArgs = append(osArgs, proxyArgs...)
		startAndWait(portNum, osArgs)
	})

	// TestCase:
	// client auth tls --->
	// gatekeeper client verify enabled ---> client auth to upstream ---> upstream client verify enabled
	When("Performing standard login", func() {
		It(
			"should login with user/password and logout successfully",
			Label("code_flow", "basic_case", "mtls"),
			func(_ context.Context) {
				var err error

				rClient := resty.New()
				// we are using same cert/key as for server tls also to test client auth
				// this is just to make it more easier for us
				clientPair, err := tls.LoadX509KeyPair(tlsCertificate, tlsPrivateKey)
				Expect(err).NotTo(HaveOccurred())

				tlsConfig := &tls.Config{
					RootCAs:      caPool,
					MinVersion:   tls.VersionTLS13,
					Certificates: []tls.Certificate{clientPair},
				}

				rClient.SetTLSClientConfig(tlsConfig)
				resp := codeFlowLogin(rClient, proxyAddress, http.StatusOK, testUser, testPass)
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body := resp.Body()

				Expect(strings.Contains(string(body), postLoginRedirectPath)).To(BeTrue())

				jarURI, err := url.Parse(proxyAddress)
				Expect(err).NotTo(HaveOccurred())

				cookiesLogin := rClient.GetClient().Jar.Cookies(jarURI)

				var accessCookieLogin string

				for _, cook := range cookiesLogin {
					if cook.Name == constant.AccessCookie {
						accessCookieLogin = cook.Value
					}
				}

				By("wait for access token expiration")

				time.Sleep(testAccessTokenExp)

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(err).NotTo(HaveOccurred())

				cookiesAfterRefresh := rClient.GetClient().Jar.Cookies(jarURI)

				var accessCookieAfterRefresh string

				for _, cook := range cookiesAfterRefresh {
					if cook.Name == constant.AccessCookie {
						accessCookieAfterRefresh = cook.Value
					}
				}

				_, err = jwt.ParseSigned(accessCookieAfterRefresh, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())
				Expect(accessCookieLogin).NotTo(Equal(accessCookieAfterRefresh))

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(body).To(ContainSubstring(`"X-Auth-Email":[""]`))

				resp, err = rClient.R().Get(proxyAddress + logoutURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))

				rClient.SetRedirectPolicy(resty.NoRedirectPolicy())
				resp, _ = rClient.R().Get(proxyAddress)
				Expect(resp.StatusCode()).To(Equal(http.StatusSeeOther))
			},
		)
	})
})

var _ = Describe("Code Flow PKCE login/logout", func() {
	var (
		portNum      string
		proxyAddress string
		server       *http.Server
	)

	errGroup, _ := errgroup.WithContext(context.Background())
	baseURI := "/base"

	AfterEach(func() {
		if server != nil {
			err := server.Shutdown(context.Background())
			Expect(err).NotTo(HaveOccurred())
		}

		if errGroup != nil {
			err := errGroup.Wait()
			Expect(err).NotTo(HaveOccurred())
		}
	})

	BeforeEach(func() {
		var (
			err             error
			upstreamSvcPort string
		)

		server, upstreamSvcPort = startAndWaitTestUpstream(errGroup, false, false, false)
		portNum, err = generateRandomPort()
		Expect(err).NotTo(HaveOccurred())

		proxyAddress = localURI + portNum

		proxyArgs := []string{
			"--discovery-url=" + idpRealmURI,
			"--openid-provider-timeout=300s",
			"--tls-openid-provider-ca-certificate=" + tlsCaCertificate,
			"--tls-openid-provider-client-certificate=" + tlsCertificate,
			"--tls-openid-provider-client-private-key=" + tlsPrivateKey,
			"--listen=" + allInterfaces + portNum,
			"--client-id=" + pkceTestClient,
			"--client-secret=" + pkceTestClientSecret,
			"--upstream-url=" + localURI + upstreamSvcPort,
			"--no-redirects=false",
			"--enable-default-deny=false",
			"--enable-default-deny-strict=false",
			"--resources=uri=/*|roles=uma_authorization,offline_access",
			"--skip-access-token-clientid-check=true",
			"--skip-access-token-issuer-check=true",
			"--openid-provider-retry-count=30",
			"--secure-cookie=false",
			"--enable-pkce=true",
			"--cookie-pkce-name=" + pkceCookieName,
			"--enable-encrypted-token=false",
			"--tls-cert=" + tlsCertificate,
			"--tls-private-key=" + tlsPrivateKey,
			"--upstream-ca=" + tlsCaCertificate,
			"--post-login-redirect-path=" + postLoginRedirectPath,
			"--base-uri=" + baseURI,
			"--cookie-path=/",
		}

		osArgs := make([]string, 0, 1+len(proxyArgs))
		osArgs = append(osArgs, os.Args[0])
		osArgs = append(osArgs, proxyArgs...)
		startAndWait(portNum, osArgs)
	})

	When("Peforming standard login", func() {
		It(
			"should login with user/password and logout successfully",
			Label("code_flow"),
			Label("pkce"),
			func(_ context.Context) {
				var err error

				rClient := resty.New()
				rClient.SetTLSClientConfig(&tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS13})

				resp := codeFlowLogin(rClient, proxyAddress+baseURI, http.StatusOK, testUser, testPass)
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))

				body := resp.Body()
				Expect(strings.Contains(string(body), pkceCookieName)).To(BeTrue())
				Expect(strings.Contains(string(body), postLoginRedirectPath)).To(BeTrue())

				resp, err = rClient.R().Get(proxyAddress + baseURI + logoutURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))

				rClient.SetRedirectPolicy(resty.NoRedirectPolicy())
				resp, _ = rClient.R().Get(proxyAddress)
				Expect(resp.StatusCode()).To(Equal(http.StatusSeeOther))
			},
		)
	})
})

var _ = Describe("Code Flow PKCE login/logout with token compression and encryption", func() {
	var (
		portNum      string
		proxyAddress string
		server       *http.Server
	)

	errGroup, _ := errgroup.WithContext(context.Background())

	AfterEach(func() {
		if server != nil {
			err := server.Shutdown(context.Background())
			Expect(err).NotTo(HaveOccurred())
		}

		if errGroup != nil {
			err := errGroup.Wait()
			Expect(err).NotTo(HaveOccurred())
		}
	})

	BeforeEach(func() {
		var (
			err             error
			upstreamSvcPort string
		)

		server, upstreamSvcPort = startAndWaitTestUpstream(errGroup, false, false, false)
		portNum, err = generateRandomPort()
		Expect(err).NotTo(HaveOccurred())

		proxyAddress = localURI + portNum

		proxyArgs := []string{
			"--discovery-url=" + idpRealmURI,
			"--openid-provider-timeout=300s",
			"--tls-openid-provider-ca-certificate=" + tlsCaCertificate,
			"--tls-openid-provider-client-certificate=" + tlsCertificate,
			"--tls-openid-provider-client-private-key=" + tlsPrivateKey,
			"--listen=" + allInterfaces + portNum,
			"--client-id=" + pkceTestClient,
			"--client-secret=" + pkceTestClientSecret,
			"--upstream-url=" + localURI + upstreamSvcPort,
			"--no-redirects=false",
			"--enable-default-deny=false",
			"--enable-default-deny-strict=false",
			"--resources=uri=/*|roles=uma_authorization,offline_access",
			"--skip-access-token-clientid-check=true",
			"--skip-access-token-issuer-check=true",
			"--openid-provider-retry-count=30",
			"--secure-cookie=false",
			"--enable-pkce=true",
			"--cookie-pkce-name=" + pkceCookieName,
			"--enable-encrypted-token=true",
			"--enable-refresh-tokens=true",
			"--encryption-key=" + testKey,
			"--enable-compress-token=true",
			"--tls-cert=" + tlsCertificate,
			"--tls-private-key=" + tlsPrivateKey,
			"--upstream-ca=" + tlsCaCertificate,
		}

		osArgs := make([]string, 0, 1+len(proxyArgs))
		osArgs = append(osArgs, os.Args[0])
		osArgs = append(osArgs, proxyArgs...)
		startAndWait(portNum, osArgs)
	})

	When("Peforming standard login", func() {
		It(
			"should login with user/password and logout successfully",
			Label("code_flow", "pkce"),
			func(_ context.Context) {
				var err error

				rClient := resty.New()
				rClient.SetTLSClientConfig(&tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS13})

				resp := codeFlowLogin(rClient, proxyAddress, http.StatusOK, testUser, testPass)
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))

				body := resp.Body()
				Expect(strings.Contains(string(body), pkceCookieName)).To(BeTrue())

				jarURI, err := url.Parse(proxyAddress)
				Expect(err).NotTo(HaveOccurred())

				cookiesLogin := rClient.GetClient().Jar.Cookies(jarURI)

				var (
					accessCookieLogin  string
					refreshCookieLogin string
				)

				for _, cook := range cookiesLogin {
					if cook.Name == constant.AccessCookie {
						accessCookieLogin = cook.Value
					}

					if cook.Name == constant.RefreshCookie {
						refreshCookieLogin = cook.Value
					}
				}

				accessCookieLogin, err = session.DecryptAndDecompressToken(accessCookieLogin, testKey)
				Expect(err).NotTo(HaveOccurred())
				_, err = jwt.ParseSigned(accessCookieLogin, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())

				refreshCookieLogin, err = session.DecryptAndDecompressToken(refreshCookieLogin, testKey)
				Expect(err).NotTo(HaveOccurred())
				_, err = jwt.ParseSigned(refreshCookieLogin, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())

				time.Sleep(testAccessTokenExp)

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(err).NotTo(HaveOccurred())

				cookiesAfterRefresh := rClient.GetClient().Jar.Cookies(jarURI)

				var (
					accessCookieAfterRefresh  string
					refreshCookieAfterRefresh string
				)

				for _, cook := range cookiesAfterRefresh {
					if cook.Name == constant.AccessCookie {
						accessCookieAfterRefresh = cook.Value
					}

					if cook.Name == constant.RefreshCookie {
						refreshCookieAfterRefresh = cook.Value
					}
				}

				Expect(accessCookieLogin).NotTo(Equal(accessCookieAfterRefresh))

				accessCookieAfterRefresh, err = session.DecryptAndDecompressToken(accessCookieAfterRefresh, testKey)
				Expect(err).NotTo(HaveOccurred())
				_, err = jwt.ParseSigned(accessCookieAfterRefresh, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())

				refreshCookieAfterRefresh, err = session.DecryptAndDecompressToken(refreshCookieAfterRefresh, testKey)
				Expect(err).NotTo(HaveOccurred())
				_, err = jwt.ParseSigned(refreshCookieAfterRefresh, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(err).NotTo(HaveOccurred())

				resp, err = rClient.R().Get(proxyAddress + logoutURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))

				rClient.SetRedirectPolicy(resty.NoRedirectPolicy())
				resp, _ = rClient.R().Get(proxyAddress)
				Expect(resp.StatusCode()).To(Equal(http.StatusSeeOther))
			},
		)
	})
})

var _ = Describe("Code Flow PKCE login/logout with compression and without access token encryption", func() {
	var (
		portNum      string
		proxyAddress string
		server       *http.Server
	)

	errGroup, _ := errgroup.WithContext(context.Background())

	AfterEach(func() {
		if server != nil {
			err := server.Shutdown(context.Background())
			Expect(err).NotTo(HaveOccurred())
		}

		if errGroup != nil {
			err := errGroup.Wait()
			Expect(err).NotTo(HaveOccurred())
		}
	})

	BeforeEach(func() {
		var (
			err             error
			upstreamSvcPort string
		)

		server, upstreamSvcPort = startAndWaitTestUpstream(errGroup, false, false, false)
		portNum, err = generateRandomPort()
		Expect(err).NotTo(HaveOccurred())

		proxyAddress = localURI + portNum

		proxyArgs := []string{
			"--discovery-url=" + idpRealmURI,
			"--openid-provider-timeout=300s",
			"--tls-openid-provider-ca-certificate=" + tlsCaCertificate,
			"--tls-openid-provider-client-certificate=" + tlsCertificate,
			"--tls-openid-provider-client-private-key=" + tlsPrivateKey,
			"--listen=" + allInterfaces + portNum,
			"--client-id=" + pkceTestClient,
			"--client-secret=" + pkceTestClientSecret,
			"--upstream-url=" + localURI + upstreamSvcPort,
			"--no-redirects=false",
			"--enable-default-deny=false",
			"--enable-default-deny-strict=false",
			"--resources=uri=/*|roles=uma_authorization,offline_access",
			"--skip-access-token-clientid-check=true",
			"--skip-access-token-issuer-check=true",
			"--openid-provider-retry-count=30",
			"--secure-cookie=false",
			"--enable-pkce=true",
			"--cookie-pkce-name=" + pkceCookieName,
			"--enable-encrypted-token=false",
			"--enable-refresh-tokens=true",
			"--encryption-key=" + testKey,
			"--enable-compress-token=true",
			"--tls-cert=" + tlsCertificate,
			"--tls-private-key=" + tlsPrivateKey,
			"--upstream-ca=" + tlsCaCertificate,
		}

		osArgs := make([]string, 0, 1+len(proxyArgs))
		osArgs = append(osArgs, os.Args[0])
		osArgs = append(osArgs, proxyArgs...)
		startAndWait(portNum, osArgs)
	})

	When("Peforming standard login", func() {
		It(
			"should login with user/password and logout successfully",
			Label("code_flow", "pkce"),
			func(_ context.Context) {
				var err error

				rClient := resty.New()
				rClient.SetTLSClientConfig(&tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS13})

				resp := codeFlowLogin(rClient, proxyAddress, http.StatusOK, testUser, testPass)
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))

				body := resp.Body()
				Expect(strings.Contains(string(body), pkceCookieName)).To(BeTrue())

				jarURI, err := url.Parse(proxyAddress)
				Expect(err).NotTo(HaveOccurred())

				cookiesLogin := rClient.GetClient().Jar.Cookies(jarURI)

				var (
					accessCookieLogin  string
					refreshCookieLogin string
				)

				for _, cook := range cookiesLogin {
					if cook.Name == constant.AccessCookie {
						accessCookieLogin = cook.Value
					}

					if cook.Name == constant.RefreshCookie {
						refreshCookieLogin = cook.Value
					}
				}

				accessCookieLogin, err = session.DecompressToken(accessCookieLogin)
				Expect(err).NotTo(HaveOccurred())
				_, err = jwt.ParseSigned(accessCookieLogin, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())

				_, err = session.DecryptAndDecompressToken(refreshCookieLogin, testKey)
				Expect(err).NotTo(HaveOccurred())

				time.Sleep(testAccessTokenExp)

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(err).NotTo(HaveOccurred())

				cookiesAfterRefresh := rClient.GetClient().Jar.Cookies(jarURI)

				var (
					accessCookieAfterRefresh  string
					refreshCookieAfterRefresh string
				)

				for _, cook := range cookiesAfterRefresh {
					if cook.Name == constant.AccessCookie {
						accessCookieAfterRefresh = cook.Value
					}

					if cook.Name == constant.RefreshCookie {
						refreshCookieAfterRefresh = cook.Value
					}
				}

				Expect(accessCookieLogin).NotTo(Equal(accessCookieAfterRefresh))

				accessCookieAfterRefresh, err = session.DecompressToken(accessCookieAfterRefresh)
				Expect(err).NotTo(HaveOccurred())
				_, err = jwt.ParseSigned(accessCookieAfterRefresh, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())

				refreshCookieAfterRefresh, err = session.DecryptAndDecompressToken(refreshCookieAfterRefresh, testKey)
				Expect(err).NotTo(HaveOccurred())
				_, err = jwt.ParseSigned(refreshCookieAfterRefresh, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(err).NotTo(HaveOccurred())

				resp, err = rClient.R().Get(proxyAddress + logoutURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))

				rClient.SetRedirectPolicy(resty.NoRedirectPolicy())
				resp, _ = rClient.R().Get(proxyAddress)
				Expect(resp.StatusCode()).To(Equal(http.StatusSeeOther))
			},
		)
	})
})

var _ = Describe("Code Flow login/logout with session check", func() {
	var (
		portNum           string
		proxyAddressFirst string
		proxyAddressSec   string
		server            *http.Server
	)

	errGroup, _ := errgroup.WithContext(context.Background())

	AfterEach(func() {
		if server != nil {
			err := server.Shutdown(context.Background())
			Expect(err).NotTo(HaveOccurred())
		}

		if errGroup != nil {
			err := errGroup.Wait()
			Expect(err).NotTo(HaveOccurred())
		}
	})

	BeforeEach(func() {
		var (
			err             error
			upstreamSvcPort string
		)

		server, upstreamSvcPort = startAndWaitTestUpstream(errGroup, false, false, false)
		portNum, err = generateRandomPort()
		Expect(err).NotTo(HaveOccurred())

		proxyAddressFirst = "https://127.0.0.1:" + portNum

		proxyArgs := []string{
			"--discovery-url=" + idpRealmURI,
			"--openid-provider-timeout=300s",
			"--tls-openid-provider-ca-certificate=" + tlsCaCertificate,
			"--tls-openid-provider-client-certificate=" + tlsCertificate,
			"--tls-openid-provider-client-private-key=" + tlsPrivateKey,
			"--listen=" + allInterfaces + portNum,
			"--client-id=" + testClient,
			"--client-secret=" + testClientSecret,
			"--upstream-url=" + localURI + upstreamSvcPort,
			"--no-redirects=false",
			"--enable-default-deny=false",
			"--enable-default-deny-strict=false",
			"--resources=uri=/*|roles=uma_authorization,offline_access",
			"--skip-access-token-clientid-check=true",
			"--skip-access-token-issuer-check=true",
			"--openid-provider-retry-count=30",
			"--secure-cookie=false",
			"--enable-idp-session-check=true",
			"--enable-logout-redirect=true",
			"--enable-id-token-cookie=true",
			"--post-logout-redirect-uri=http://google.com",
			"--enable-encrypted-token=false",
			"--enable-pkce=false",
			"--tls-cert=" + tlsCertificate,
			"--tls-private-key=" + tlsPrivateKey,
			"--upstream-ca=" + tlsCaCertificate,
		}

		osArgs := make([]string, 0, 1+len(proxyArgs))
		osArgs = append(osArgs, os.Args[0])
		osArgs = append(osArgs, proxyArgs...)
		startAndWait(portNum, osArgs)

		portNum, err = generateRandomPort()
		Expect(err).NotTo(HaveOccurred())

		proxyAddressSec = localURI + portNum

		proxyArgs = []string{
			"--discovery-url=" + idpRealmURI,
			"--openid-provider-timeout=300s",
			"--tls-openid-provider-ca-certificate=" + tlsCaCertificate,
			"--tls-openid-provider-client-certificate=" + tlsCertificate,
			"--tls-openid-provider-client-private-key=" + tlsPrivateKey,
			"--listen=" + allInterfaces + portNum,
			"--client-id=" + pkceTestClient,
			"--client-secret=" + pkceTestClientSecret,
			"--upstream-url=" + localURI + upstreamSvcPort,
			"--no-redirects=false",
			"--enable-default-deny=false",
			"--enable-default-deny-strict=false",
			"--resources=uri=/*|roles=uma_authorization,offline_access",
			"--skip-access-token-clientid-check=true",
			"--skip-access-token-issuer-check=true",
			"--openid-provider-retry-count=30",
			"--secure-cookie=false",
			"--enable-pkce=true",
			"--cookie-pkce-name=" + pkceCookieName,
			"--enable-idp-session-check=true",
			"--enable-logout-redirect=true",
			"--enable-id-token-cookie=true",
			"--post-logout-redirect-uri=http://google.com",
			"--enable-encrypted-token=false",
			"--tls-cert=" + tlsCertificate,
			"--tls-private-key=" + tlsPrivateKey,
			"--upstream-ca=" + tlsCaCertificate,
		}

		osArgs = make([]string, 0, 1+len(proxyArgs))
		osArgs = append(osArgs, os.Args[0])
		osArgs = append(osArgs, proxyArgs...)
		startAndWait(portNum, osArgs)
	})

	When("Login user with one browser client on two clients/app and logout on one of them", func() {
		It("should logout on both successfully", func(_ context.Context) {
			var err error

			rClient := resty.New()
			rClient.SetTLSClientConfig(&tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS13})
			resp := codeFlowLogin(rClient, proxyAddressFirst, http.StatusOK, testUser, testPass)
			Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
			resp = codeFlowLogin(rClient, proxyAddressSec, http.StatusOK, testUser, testPass)
			Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))

			resp, err = rClient.R().Get(proxyAddressFirst + testPath)
			Expect(err).NotTo(HaveOccurred())

			body := resp.Body()
			Expect(strings.Contains(string(body), testPath)).To(BeTrue())

			resp, err = rClient.R().Get(proxyAddressSec + testPath)
			Expect(err).NotTo(HaveOccurred())
			Expect(resp.StatusCode()).To(Equal(http.StatusOK))
			body = resp.Body()
			Expect(strings.Contains(string(body), testPath)).To(BeTrue())

			By("Logout user on first client")

			resp, err = rClient.R().Get(proxyAddressFirst + logoutURI)
			Expect(err).NotTo(HaveOccurred())
			Expect(resp.StatusCode()).To(Equal(http.StatusOK))

			By("Verify logged out on second client")
			rClient.SetRedirectPolicy(resty.NoRedirectPolicy())
			resp, _ = rClient.R().Get(proxyAddressSec)
			Expect(resp.StatusCode()).To(Equal(http.StatusSeeOther))

			By("Verify logged out on first client")
			rClient.SetRedirectPolicy(resty.NoRedirectPolicy())
			resp, _ = rClient.R().Get(proxyAddressFirst)
			Expect(resp.StatusCode()).To(Equal(http.StatusSeeOther))
		})
	})
})

var _ = Describe("Level Of Authentication Code Flow login/logout", func() {
	var (
		portNum      string
		proxyAddress string
		server       *http.Server
	)

	errGroup, _ := errgroup.WithContext(context.Background())

	AfterEach(func() {
		if server != nil {
			err := server.Shutdown(context.Background())
			Expect(err).NotTo(HaveOccurred())
		}

		if errGroup != nil {
			err := errGroup.Wait()
			Expect(err).NotTo(HaveOccurred())
		}
	})

	BeforeEach(func() {
		var (
			err             error
			upstreamSvcPort string
		)

		server, upstreamSvcPort = startAndWaitTestUpstream(errGroup, false, false, false)
		portNum, err = generateRandomPort()
		Expect(err).NotTo(HaveOccurred())

		proxyAddress = localURI + portNum

		proxyArgs := []string{
			"--discovery-url=" + idpRealmURI,
			"--openid-provider-timeout=300s",
			"--tls-openid-provider-ca-certificate=" + tlsCaCertificate,
			"--tls-openid-provider-client-certificate=" + tlsCertificate,
			"--tls-openid-provider-client-private-key=" + tlsPrivateKey,
			"--listen=" + allInterfaces + portNum,
			"--client-id=" + loaTestClient,
			"--client-secret=" + loaTestClientSecret,
			"--upstream-url=" + localURI + upstreamSvcPort,
			"--no-redirects=false",
			"--skip-access-token-clientid-check=true",
			"--skip-access-token-issuer-check=true",
			"--enable-idp-session-check=false",
			"--enable-loa=true",
			"--verbose=true",
			"--enable-default-deny=false",
			"--enable-default-deny-strict=false",
			"--resources=uri=/*|roles=uma_authorization,offline_access",
			"--resources=uri=" + loaPath + "|acr=level1,level2",
			"--resources=uri=" + loaStepUpPath + "|acr=level2",
			"--openid-provider-retry-count=30",
			"--enable-refresh-tokens=true",
			"--encryption-key=" + testKey,
			"--secure-cookie=false",
			"--post-login-redirect-path=" + postLoginRedirectPath,
			"--enable-encrypted-token=false",
			"--enable-pkce=false",
			"--tls-cert=" + tlsCertificate,
			"--tls-private-key=" + tlsPrivateKey,
			"--upstream-ca=" + tlsCaCertificate,
		}

		osArgs := make([]string, 0, 1+len(proxyArgs))
		osArgs = append(osArgs, os.Args[0])
		osArgs = append(osArgs, proxyArgs...)
		startAndWait(portNum, osArgs)
	})

	When("Performing standard loa login", func() {
		It(
			"should login with loa level1=user/password and logout successfully",
			Label("code_flow"),
			Label("basic_case"),
			Label("loa"),
			func(_ context.Context) {
				var err error

				rClient := resty.New()
				rClient.SetTLSClientConfig(&tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS13})
				resp := codeFlowLogin(rClient, proxyAddress, http.StatusOK, testLoAUser, testLoAPass)
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body := resp.Body()

				Expect(strings.Contains(string(body), postLoginRedirectPath)).To(BeTrue())

				jarURI, err := url.Parse(proxyAddress)
				Expect(err).NotTo(HaveOccurred())

				cookiesLogin := rClient.GetClient().Jar.Cookies(jarURI)

				var accessCookieLogin string

				for _, cook := range cookiesLogin {
					if cook.Name == constant.AccessCookie {
						accessCookieLogin = cook.Value
					}
				}

				time.Sleep(testAccessTokenExp)

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(err).NotTo(HaveOccurred())

				cookiesAfterRefresh := rClient.GetClient().Jar.Cookies(jarURI)

				var accessCookieAfterRefresh string

				for _, cook := range cookiesAfterRefresh {
					if cook.Name == constant.AccessCookie {
						accessCookieAfterRefresh = cook.Value
					}
				}

				_, err = jwt.ParseSigned(accessCookieAfterRefresh, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())

				Expect(accessCookieLogin).NotTo(Equal(accessCookieAfterRefresh))

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))

				By("verify access token contains default acr value")

				token, err := jwt.ParseSigned(accessCookieLogin, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())

				customClaims := models.CustClaims{}
				err = token.UnsafeClaimsWithoutVerification(&customClaims)
				Expect(err).NotTo(HaveOccurred())
				Expect(customClaims.Acr).To(Equal(loaDefaultLevel))

				resp, err = rClient.R().Get(proxyAddress + logoutURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))

				rClient.SetRedirectPolicy(resty.NoRedirectPolicy())
				resp, _ = rClient.R().Get(proxyAddress)
				Expect(resp.StatusCode()).To(Equal(http.StatusSeeOther))
			},
		)
	})

	When("Performing step up loa login", func() {
		It(
			"should login with loa level2=user/password and logout successfully",
			Label("code_flow"),
			Label("basic_case"),
			Label("loa"),
			func(_ context.Context) {
				var err error

				rClient := resty.New()
				rClient.SetTLSClientConfig(&tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS13})
				resp := codeFlowLogin(rClient, proxyAddress, http.StatusOK, testLoAUser, testLoAPass)
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body := resp.Body()

				Expect(strings.Contains(string(body), postLoginRedirectPath)).To(BeTrue())

				jarURI, err := url.Parse(proxyAddress)
				Expect(err).NotTo(HaveOccurred())

				cookiesLogin := rClient.GetClient().Jar.Cookies(jarURI)

				var accessCookieLogin string

				for _, cook := range cookiesLogin {
					if cook.Name == constant.AccessCookie {
						accessCookieLogin = cook.Value
					}
				}

				By("verify access token contains default acr value")

				token, err := jwt.ParseSigned(accessCookieLogin, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())

				customClaims := models.CustClaims{}
				err = token.UnsafeClaimsWithoutVerification(&customClaims)
				Expect(err).NotTo(HaveOccurred())
				Expect(customClaims.Acr).To(Equal(loaDefaultLevel))

				By("make step up request")

				resp, err = rClient.R().Get(proxyAddress + loaStepUpPath)
				Expect(err).NotTo(HaveOccurred())

				body = resp.Body()

				doc, err := goquery.NewDocumentFromReader(bytes.NewReader(body))
				Expect(err).NotTo(HaveOccurred())

				selection := doc.Find("#kc-otp-login-form")
				Expect(selection).ToNot(BeNil())
				Expect(selection.Nodes).ToNot(BeEmpty())

				selection.Each(func(_ int, s *goquery.Selection) {
					action, exists := s.Attr("action")
					Expect(exists).To(BeTrue())

					otp, errOtp := totp.GenerateCode(otpSecret, time.Now().UTC())
					Expect(errOtp).NotTo(HaveOccurred())
					rClient.FormData.Del("username")
					rClient.FormData.Del("password")
					rClient.FormData.Set("otp", otp)
					rClient.SetRedirectPolicy(resty.FlexibleRedirectPolicy(2))
					rClient.SetBaseURL(proxyAddress)
					resp, err = rClient.R().Post(action)
					loc := resp.Header().Get("Location")

					resp, err = rClient.R().Get(loc)
					Expect(err).NotTo(HaveOccurred())
					Expect(strings.Contains(string(resp.Body()), loaStepUpPath)).To(BeTrue())
					Expect(resp.StatusCode()).To(Equal(http.StatusOK))

					By("verify access token contains raised acr value")

					cookiesLogin := rClient.GetClient().Jar.Cookies(jarURI)

					var accessCookieLogin string

					for _, cook := range cookiesLogin {
						if cook.Name == constant.AccessCookie {
							accessCookieLogin = cook.Value
						}
					}

					token, err = jwt.ParseSigned(accessCookieLogin, constant.SignatureAlgs[:])
					Expect(err).NotTo(HaveOccurred())

					customClaims := models.CustClaims{}
					err = token.UnsafeClaimsWithoutVerification(&customClaims)
					Expect(err).NotTo(HaveOccurred())
					Expect(customClaims.Acr).To(Equal(loaStepUpLevel))
				})

				resp, err = rClient.R().Get(proxyAddress + logoutURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))

				rClient.SetRedirectPolicy(resty.NoRedirectPolicy())
				resp, _ = rClient.R().Get(proxyAddress)
				Expect(resp.StatusCode()).To(Equal(http.StatusSeeOther))
			},
		)
	})
})

var _ = Describe("User/password login/logout", func() {
	var (
		portNum      string
		proxyAddress string
		server       *http.Server
	)

	errGroup, _ := errgroup.WithContext(context.Background())

	AfterEach(func() {
		if server != nil {
			err := server.Shutdown(context.Background())
			Expect(err).NotTo(HaveOccurred())
		}

		if errGroup != nil {
			err := errGroup.Wait()
			Expect(err).NotTo(HaveOccurred())
		}
	})

	BeforeEach(func() {
		var (
			err             error
			upstreamSvcPort string
		)

		server, upstreamSvcPort = startAndWaitTestUpstream(errGroup, false, false, false)
		portNum, err = generateRandomPort()
		Expect(err).NotTo(HaveOccurred())

		proxyAddress = localURI + portNum

		proxyArgs := []string{
			"--discovery-url=" + idpRealmURI,
			"--openid-provider-timeout=300s",
			"--tls-openid-provider-ca-certificate=" + tlsCaCertificate,
			"--tls-openid-provider-client-certificate=" + tlsCertificate,
			"--tls-openid-provider-client-private-key=" + tlsPrivateKey,
			"--listen=" + allInterfaces + portNum,
			"--client-id=" + testClient,
			"--client-secret=" + testClientSecret,
			"--upstream-url=" + localURI + upstreamSvcPort,
			"--no-redirects=false",
			"--skip-access-token-clientid-check=true",
			"--skip-access-token-issuer-check=true",
			"--enable-idp-session-check=false",
			"--enable-default-deny=false",
			"--enable-default-deny-strict=false",
			"--resources=uri=/*|roles=uma_authorization,offline_access",
			"--openid-provider-retry-count=30",
			"--enable-refresh-tokens=true",
			"--encryption-key=" + testKey,
			"--secure-cookie=false",
			"--post-login-redirect-path=" + postLoginRedirectPath,
			"--enable-login-handler=true",
			"--enable-encrypted-token=false",
			"--enable-pkce=false",
			"--tls-cert=" + tlsCertificate,
			"--tls-private-key=" + tlsPrivateKey,
			"--upstream-ca=" + tlsCaCertificate,
		}

		osArgs := make([]string, 0, 1+len(proxyArgs))
		osArgs = append(osArgs, os.Args[0])
		osArgs = append(osArgs, proxyArgs...)
		startAndWait(portNum, osArgs)
	})

	When("Performing user/password login", func() {
		It(
			"should login with user/password and logout successfully",
			Label("user_password_flow"),
			Label("basic_case"),
			func(_ context.Context) {
				var err error

				rClient := resty.New()
				rClient.SetTLSClientConfig(&tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS13})
				resp := userPasswordLogin(rClient, proxyAddress, http.StatusOK, testUser, testPass)
				body := resp.Body()

				jarURI, err := url.Parse(proxyAddress)
				Expect(err).NotTo(HaveOccurred())

				cookiesLogin := rClient.GetClient().Jar.Cookies(jarURI)

				var (
					accessCookieLogin  string
					refreshCookieLogin string
				)

				for _, cook := range cookiesLogin {
					if cook.Name == constant.AccessCookie {
						accessCookieLogin = cook.Value
					}

					if cook.Name == constant.RefreshCookie {
						refreshCookieLogin = cook.Value
					}
				}

				Expect(strings.Contains(string(body), accessCookieLogin)).To(BeTrue())
				Expect(strings.Contains(string(body), refreshCookieLogin)).To(BeTrue())

				time.Sleep(testAccessTokenExp)

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(err).NotTo(HaveOccurred())

				cookiesAfterRefresh := rClient.GetClient().Jar.Cookies(jarURI)

				var accessCookieAfterRefresh string

				for _, cook := range cookiesAfterRefresh {
					if cook.Name == constant.AccessCookie {
						accessCookieAfterRefresh = cook.Value
					}
				}

				_, err = jwt.ParseSigned(accessCookieAfterRefresh, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())
				Expect(accessCookieLogin).NotTo(Equal(accessCookieAfterRefresh))

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()

				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))

				resp, err = rClient.R().Get(proxyAddress + logoutURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))

				rClient.SetRedirectPolicy(resty.NoRedirectPolicy())
				resp, _ = rClient.R().Get(proxyAddress)
				Expect(resp.StatusCode()).To(Equal(http.StatusSeeOther))
			},
		)
	})

	When("Performing code flow login and then user/password login", func() {
		It(
			"should login with user/password and logout successfully",
			Label("user_password_flow"),
			Label("basic_case"),
			func(_ context.Context) {
				var err error

				rClient := resty.New()
				rClient.SetTLSClientConfig(&tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS13})
				resp := codeFlowLoginSaveStateCookie(rClient, proxyAddress, http.StatusOK, testUser, testPass)
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body := resp.Body()
				Expect(strings.Contains(string(body), postLoginRedirectPath)).To(BeTrue())

				jarURI, err := url.Parse(proxyAddress)
				Expect(err).NotTo(HaveOccurred())

				cookiesLogin := rClient.GetClient().Jar.Cookies(jarURI)

				var codeAccessCookieLogin string

				for _, cook := range cookiesLogin {
					if cook.Name == constant.AccessCookie {
						codeAccessCookieLogin = cook.Value
					}
				}

				resp = userPasswordLogin(rClient, proxyAddress, http.StatusOK, testUser, testPass)
				body = resp.Body()

				jarURI, err = url.Parse(proxyAddress)
				Expect(err).NotTo(HaveOccurred())

				cookiesLogin = rClient.GetClient().Jar.Cookies(jarURI)

				var (
					accessCookieLogin  string
					refreshCookieLogin string
				)

				for _, cook := range cookiesLogin {
					if cook.Name == constant.AccessCookie {
						accessCookieLogin = cook.Value
					}

					if cook.Name == constant.RefreshCookie {
						refreshCookieLogin = cook.Value
					}
				}

				Expect(codeAccessCookieLogin).NotTo(Equal(accessCookieLogin))
				Expect(strings.Contains(string(body), accessCookieLogin)).To(BeTrue())
				Expect(strings.Contains(string(body), refreshCookieLogin)).To(BeTrue())

				time.Sleep(testAccessTokenExp)

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(err).NotTo(HaveOccurred())

				cookiesAfterRefresh := rClient.GetClient().Jar.Cookies(jarURI)

				var accessCookieAfterRefresh string

				for _, cook := range cookiesAfterRefresh {
					if cook.Name == constant.AccessCookie {
						accessCookieAfterRefresh = cook.Value
					}
				}

				_, err = jwt.ParseSigned(accessCookieAfterRefresh, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())
				Expect(accessCookieLogin).NotTo(Equal(accessCookieAfterRefresh))

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))

				resp, err = rClient.R().Get(proxyAddress + logoutURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))

				rClient.SetRedirectPolicy(resty.NoRedirectPolicy())
				resp, _ = rClient.R().Get(proxyAddress)
				Expect(resp.StatusCode()).To(Equal(http.StatusSeeOther))
			},
		)
	})
})

// forwarding proxy (tls client auth enabled, supplied CA cert/private key used for server cert generation for MITM)
// ---> backend proxy (tls client auth enabled) ---> backend service (tls client auth enabled).
var _ = Describe("No-redirects authorization with forwarding direct access grant mTLS", func() {
	var (
		portNum         string
		proxyAddress    string
		fwdPortNum      string
		fwdProxyAddress string
		server          *http.Server
	)

	errGroup, _ := errgroup.WithContext(context.Background())

	AfterEach(func() {
		if server != nil {
			err := server.Shutdown(context.Background())
			Expect(err).NotTo(HaveOccurred())
		}

		if errGroup != nil {
			err := errGroup.Wait()
			Expect(err).NotTo(HaveOccurred())
		}
	})

	BeforeEach(func() {
		var (
			err             error
			upstreamSvcPort string
		)

		server, upstreamSvcPort = startAndWaitTestUpstream(errGroup, true, false, false)
		portNum, err = generateRandomPort()
		Expect(err).NotTo(HaveOccurred())
		fwdPortNum, err = generateRandomPort()
		Expect(err).NotTo(HaveOccurred())

		proxyAddress = localURI + portNum
		fwdProxyAddress = httpLocalURI + fwdPortNum

		proxyArgs := []string{
			"--discovery-url=" + idpRealmURI,
			"--openid-provider-timeout=300s",
			"--tls-openid-provider-ca-certificate=" + tlsCaCertificate,
			"--tls-openid-provider-client-certificate=" + tlsCertificate,
			"--tls-openid-provider-client-private-key=" + tlsPrivateKey,
			"--listen=" + allInterfaces + portNum,
			"--client-id=" + testClient,
			"--client-secret=" + testClientSecret,
			"--upstream-url=" + localURI + upstreamSvcPort,
			"--no-redirects=true",
			"--enable-default-deny=false",
			"--enable-default-deny-strict=false",
			"--resources=uri=/*|roles=uma_authorization,offline_access",
			"--skip-access-token-clientid-check=true",
			"--skip-access-token-issuer-check=true",
			"--openid-provider-retry-count=30",
			"--verbose=true",
			"--enable-idp-session-check=false",
			"--enable-encrypted-token=false",
			"--enable-pkce=false",
			"--tls-cert=" + tlsCertificate,
			"--tls-private-key=" + tlsPrivateKey,
			"--upstream-ca=" + tlsCaCertificate,
			"--tls-client-certificate=" + tlsCertificate,
			"--tls-client-private-key=" + tlsPrivateKey,
			"--tls-client-ca-certificate=" + tlsCaCertificate,
		}

		fwdProxyArgs := []string{
			"--discovery-url=" + idpRealmURI,
			"--openid-provider-timeout=300s",
			"--tls-openid-provider-ca-certificate=" + tlsCaCertificate,
			"--tls-openid-provider-client-certificate=" + tlsCertificate,
			"--tls-openid-provider-client-private-key=" + tlsPrivateKey,
			"--listen=" + allInterfaces + fwdPortNum,
			"--client-id=" + testClient,
			"--client-secret=" + testClientSecret,
			"--forwarding-username=" + testUser,
			"--forwarding-password=" + testPass,
			"--verbose=false",
			"--enable-forwarding=true",
			"--enable-authorization-header=true",
			"--skip-access-token-clientid-check=true",
			"--skip-access-token-issuer-check=true",
			"--openid-provider-retry-count=30",
			"--enable-encrypted-token=false",
			"--enable-pkce=false",
			"--upstream-ca=" + tlsCaCertificate,
			"--tls-client-certificate=" + tlsCertificate,
			"--tls-client-private-key=" + tlsPrivateKey,
			"--tls-client-ca-certificate=" + tlsCaCertificate,
			"--tls-forwarding-ca-certificate=" + tlsCaCertificate,
			"--tls-forwarding-ca-private-key=" + tlsCaKey,
		}

		osArgs := make([]string, 0, 1+len(proxyArgs))
		osArgs = append(osArgs, os.Args[0])
		osArgs = append(osArgs, proxyArgs...)
		startAndWait(portNum, osArgs)

		fwdOsArgs := make([]string, 0, 1+len(fwdProxyArgs))
		fwdOsArgs = append(fwdOsArgs, os.Args[0])
		fwdOsArgs = append(fwdOsArgs, fwdProxyArgs...)
		startAndWait(fwdPortNum, fwdOsArgs)
	})

	When("Accessing resource, where user is allowed to access", func() {
		It("should login with user/password, don't access forbidden resource", func(_ context.Context) {
			rClient := resty.New().SetRedirectPolicy(resty.NoRedirectPolicy())

			// // we are using same cert/key as for server tls also to test client auth
			// this is just to make it more easier for us
			clientPair, err := tls.LoadX509KeyPair(tlsCertificate, tlsPrivateKey)
			Expect(err).NotTo(HaveOccurred())

			tlsConfig := &tls.Config{
				RootCAs:      caPool,
				MinVersion:   tls.VersionTLS13,
				Certificates: []tls.Certificate{clientPair},
			}

			rClient.SetTLSClientConfig(tlsConfig)

			rClient.SetProxy(fwdProxyAddress)
			resp, err := rClient.R().Get(proxyAddress + testPath)
			Expect(err).NotTo(HaveOccurred())
			Expect(resp.StatusCode()).To(Equal(http.StatusOK))

			body := resp.Body()
			GinkgoLogr.Info(string(body))
			Expect(strings.Contains(string(body), testPath)).To(BeTrue())
		})
	})
})

var _ = Describe("Code Flow With signing login/logout", func() {
	var (
		portNum      string
		proxyAddress string
		server       *http.Server
	)

	errGroup, _ := errgroup.WithContext(context.Background())

	AfterEach(func() {
		if server != nil {
			err := server.Shutdown(context.Background())
			Expect(err).NotTo(HaveOccurred())
		}

		if errGroup != nil {
			err := errGroup.Wait()
			Expect(err).NotTo(HaveOccurred())
		}
	})

	BeforeEach(func() {
		var (
			err             error
			upstreamSvcPort string
		)

		server, upstreamSvcPort = startAndWaitTestUpstream(errGroup, false, false, false)
		portNum, err = generateRandomPort()
		Expect(err).NotTo(HaveOccurred())

		proxyAddress = localURI + portNum

		proxyArgs := []string{
			"--discovery-url=" + idpRealmURI,
			"--openid-provider-timeout=300s",
			"--tls-openid-provider-ca-certificate=" + tlsCaCertificate,
			"--tls-openid-provider-client-certificate=" + tlsCertificate,
			"--tls-openid-provider-client-private-key=" + tlsPrivateKey,
			"--listen=" + allInterfaces + portNum,
			"--client-id=" + testClient,
			"--client-secret=" + testClientSecret,
			"--forwarding-grant-type=client_credentials",
			"--upstream-url=" + localURI + upstreamSvcPort,
			"--no-redirects=false",
			"--enable-signing=true",
			"--enable-signing-hmac",
			"--skip-access-token-clientid-check=true",
			"--skip-access-token-issuer-check=true",
			"--enable-idp-session-check=false",
			"--enable-default-deny=false",
			"--enable-default-deny-strict=false",
			"--resources=uri=/*|roles=uma_authorization,offline_access",
			"--openid-provider-retry-count=30",
			"--enable-refresh-tokens=true",
			"--encryption-key=" + testKey,
			"--secure-cookie=false",
			"--post-login-redirect-path=" + postLoginRedirectPath,
			"--enable-register-handler=false",
			"--enable-encrypted-token=true",
			"--enable-pkce=false",
			"--tls-cert=" + tlsCertificate,
			"--tls-private-key=" + tlsPrivateKey,
			"--upstream-ca=" + tlsCaCertificate,
		}

		osArgs := make([]string, 0, 1+len(proxyArgs))
		osArgs = append(osArgs, os.Args[0])
		osArgs = append(osArgs, proxyArgs...)
		startAndWait(portNum, osArgs)
	})

	When("Performing standard login with token signing and hmac signing", func() {
		It(
			"should login with user/password and logout successfully",
			Label("code_flow"),
			Label("signing_case"),
			func(_ context.Context) {
				var err error

				rClient := resty.New()
				rClient.SetTLSClientConfig(&tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS13})
				resp := codeFlowLogin(rClient, proxyAddress, http.StatusOK, testUser, testPass)
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body := resp.Body()
				Expect(strings.Contains(string(body), postLoginRedirectPath)).To(BeTrue())

				upstreamResp := &testsuite_test.FakeUpstreamResponse{}
				err = json.Unmarshal(body, &upstreamResp)
				Expect(err).NotTo(HaveOccurred())

				signingHeader := upstreamResp.Headers.Get("Authorization")
				signinToken := strings.Replace(signingHeader, constant.AuthorizationType, "", 1)
				signinToken = strings.TrimSpace(signinToken)
				tokenHeader := upstreamResp.Headers.Get("X-Auth-Token")
				hmacHeader := upstreamResp.Headers.Get(constant.HeaderXHMAC)

				Expect(signinToken).NotTo(BeEmpty())
				Expect(signinToken).NotTo(Equal(tokenHeader))
				Expect(hmacHeader).NotTo(BeEmpty())

				By("verify signing token test client")

				token, err := jwt.ParseSigned(signinToken, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())

				customClaims := models.CustClaims{}

				err = token.UnsafeClaimsWithoutVerification(&customClaims)
				Expect(err).NotTo(HaveOccurred())
				Expect(customClaims.PrefName).To(ContainSubstring(testClient))

				jarURI, err := url.Parse(proxyAddress)
				Expect(err).NotTo(HaveOccurred())

				cookiesLogin := rClient.GetClient().Jar.Cookies(jarURI)

				var accessCookieLogin string

				for _, cook := range cookiesLogin {
					if cook.Name == constant.AccessCookie {
						accessCookieLogin = cook.Value
					}
				}

				time.Sleep(testAccessTokenExp)

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(err).NotTo(HaveOccurred())

				cookiesAfterRefresh := rClient.GetClient().Jar.Cookies(jarURI)

				var accessCookieAfterRefresh string

				for _, cook := range cookiesAfterRefresh {
					if cook.Name == constant.AccessCookie {
						accessCookieAfterRefresh = cook.Value
					}
				}

				Expect(accessCookieAfterRefresh).NotTo(BeEmpty())
				Expect(accessCookieLogin).NotTo(Equal(accessCookieAfterRefresh))

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))

				resp, err = rClient.R().Get(proxyAddress + logoutURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))

				rClient.SetRedirectPolicy(resty.NoRedirectPolicy())
				resp, _ = rClient.R().Get(proxyAddress)
				Expect(resp.StatusCode()).To(Equal(http.StatusSeeOther))
			},
		)
	})
})

var _ = Describe("Reverse proxy signing", func() {
	var (
		portNum      string
		proxyAddress string
		server       *http.Server
	)

	errGroup, _ := errgroup.WithContext(context.Background())

	AfterEach(func() {
		if server != nil {
			err := server.Shutdown(context.Background())
			Expect(err).NotTo(HaveOccurred())
		}

		if errGroup != nil {
			err := errGroup.Wait()
			Expect(err).NotTo(HaveOccurred())
		}
	})

	BeforeEach(func() {
		var (
			err             error
			upstreamSvcPort string
		)

		server, upstreamSvcPort = startAndWaitTestUpstream(errGroup, false, false, false)
		portNum, err = generateRandomPort()
		Expect(err).NotTo(HaveOccurred())

		proxyAddress = localURI + portNum

		proxyArgs := []string{
			"--discovery-url=" + idpRealmURI,
			"--openid-provider-timeout=300s",
			"--tls-openid-provider-ca-certificate=" + tlsCaCertificate,
			"--tls-openid-provider-client-certificate=" + tlsCertificate,
			"--tls-openid-provider-client-private-key=" + tlsPrivateKey,
			"--listen=" + allInterfaces + portNum,
			"--client-id=" + testClient,
			"--client-secret=" + testClientSecret,
			"--forwarding-grant-type=client_credentials",
			"--upstream-url=" + localURI + upstreamSvcPort,
			"--no-redirects=false",
			"--enable-default-deny=false",
			"--enable-default-deny-strict=false",
			"--resources=uri=/*|roles=uma_authorization,offline_access",
			"--enable-signing=true",
			"--enable-signing-hmac",
			"--resources=uri=/*|white-listed=true",
			"--skip-access-token-clientid-check=true",
			"--skip-access-token-issuer-check=true",
			"--enable-idp-session-check=false",
			"--enable-default-deny=false",
			"--openid-provider-retry-count=30",
			"--enable-refresh-tokens=true",
			"--encryption-key=" + testKey,
			"--secure-cookie=false",
			"--post-login-redirect-path=" + postLoginRedirectPath,
			"--enable-register-handler=false",
			"--enable-encrypted-token=true",
			"--enable-pkce=false",
			"--tls-cert=" + tlsCertificate,
			"--tls-private-key=" + tlsPrivateKey,
			"--upstream-ca=" + tlsCaCertificate,
		}

		osArgs := make([]string, 0, 1+len(proxyArgs))
		osArgs = append(osArgs, os.Args[0])
		osArgs = append(osArgs, proxyArgs...)
		startAndWait(portNum, osArgs)
	})

	When("Performing unauthenticated request to reverse proxy", func() {
		It(
			"should forward request to upstream and add signing with token and hmac",
			Label("reverse_proxy_signing_case"),
			func(_ context.Context) {
				var err error

				rClient := resty.New()
				rClient.SetTLSClientConfig(&tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS13})
				resp, err := rClient.R().Get(proxyAddress + testPath)
				Expect(err).NotTo(HaveOccurred())

				body := resp.Body()

				upstreamResp := &testsuite_test.FakeUpstreamResponse{}
				err = json.Unmarshal(body, &upstreamResp)
				Expect(err).NotTo(HaveOccurred())

				signingHeader := upstreamResp.Headers.Get("Authorization")
				signinToken := strings.Replace(signingHeader, constant.AuthorizationType, "", 1)
				signinToken = strings.TrimSpace(signinToken)
				tokenHeader := upstreamResp.Headers.Get("X-Auth-Token")

				hmacHeader := upstreamResp.Headers.Get(constant.HeaderXHMAC)

				Expect(signinToken).NotTo(BeEmpty())
				Expect(tokenHeader).To(BeEmpty())
				Expect(hmacHeader).NotTo(BeEmpty())

				token, err := jwt.ParseSigned(signinToken, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())

				customClaims := models.CustClaims{}

				err = token.UnsafeClaimsWithoutVerification(&customClaims)
				Expect(err).NotTo(HaveOccurred())
				Expect(customClaims.PrefName).To(ContainSubstring(testClient))
			},
		)
	})
})

var _ = Describe("Code Flow login/logout EnableOptionalEncryption", func() {
	var (
		portNum      string
		proxyAddress string
		server       *http.Server
	)

	errGroup, _ := errgroup.WithContext(context.Background())

	AfterEach(func() {
		if server != nil {
			err := server.Shutdown(context.Background())
			Expect(err).NotTo(HaveOccurred())
		}

		if errGroup != nil {
			err := errGroup.Wait()
			Expect(err).NotTo(HaveOccurred())
		}
	})

	BeforeEach(func() {
		var (
			err             error
			upstreamSvcPort string
		)

		server, upstreamSvcPort = startAndWaitTestUpstream(errGroup, false, false, false)
		portNum, err = generateRandomPort()
		Expect(err).NotTo(HaveOccurred())

		proxyAddress = localURI + portNum

		proxyArgs := []string{
			"--discovery-url=" + idpRealmURI,
			"--openid-provider-timeout=300s",
			"--tls-openid-provider-ca-certificate=" + tlsCaCertificate,
			"--tls-openid-provider-client-certificate=" + tlsCertificate,
			"--tls-openid-provider-client-private-key=" + tlsPrivateKey,
			"--listen=" + allInterfaces + portNum,
			"--client-id=" + testClient,
			"--client-secret=" + testClientSecret,
			"--upstream-url=" + localURI + upstreamSvcPort,
			"--no-redirects=false",
			"--skip-access-token-clientid-check=true",
			"--skip-access-token-issuer-check=true",
			"--enable-idp-session-check=false",
			"--enable-default-deny=false",
			"--enable-default-deny-strict=false",
			"--resources=uri=/*|roles=uma_authorization,offline_access",
			"--openid-provider-retry-count=30",
			"--enable-refresh-tokens=true",
			"--encryption-key=" + testKey,
			"--secure-cookie=false",
			"--post-login-redirect-path=" + postLoginRedirectPath,
			"--enable-register-handler=true",
			"--enable-pkce=false",
			"--tls-cert=" + tlsCertificate,
			"--tls-private-key=" + tlsPrivateKey,
			"--upstream-ca=" + tlsCaCertificate,
			"--enable-encrypted-token=true",
			"--enable-optional-encryption=true",
		}

		osArgs := make([]string, 0, 1+len(proxyArgs))
		osArgs = append(osArgs, os.Args[0])
		osArgs = append(osArgs, proxyArgs...)
		startAndWait(portNum, osArgs)
	})

	When("Performing standard login", func() {
		It(
			"should login with user/password and logout successfully",
			Label("code_flow"),
			Label("enable_optional_encryption"),
			func(_ context.Context) {
				var err error

				rClient := resty.New()
				rClient.SetTLSClientConfig(&tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS13})
				resp := codeFlowLogin(rClient, proxyAddress, http.StatusOK, testUser, testPass)
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body := resp.Body()
				Expect(strings.Contains(string(body), postLoginRedirectPath)).To(BeTrue())

				jarURI, err := url.Parse(proxyAddress)
				Expect(err).NotTo(HaveOccurred())

				cookiesLogin := rClient.GetClient().Jar.Cookies(jarURI)

				var (
					accessCookieLogin  string
					refreshCookieLogin string
				)

				for _, cook := range cookiesLogin {
					if cook.Name == constant.AccessCookie {
						accessCookieLogin = cook.Value
					}

					if cook.Name == constant.RefreshCookie {
						refreshCookieLogin = cook.Value
					}
				}

				accessTokenDecr, err := encryption.DecodeText(accessCookieLogin, testKey)
				Expect(err).NotTo(HaveOccurred())
				refreshTokenDecr, err := encryption.DecodeText(refreshCookieLogin, testKey)
				Expect(err).NotTo(HaveOccurred())

				cookiesLogin = rClient.GetClient().Jar.Cookies(jarURI)

				for _, cook := range cookiesLogin {
					if cook.Name == constant.AccessCookie {
						cook.Value = accessTokenDecr
					}

					if cook.Name == constant.RefreshCookie {
						cook.Value = refreshTokenDecr
					}
				}

				rClient.GetClient().Jar.SetCookies(jarURI, cookiesLogin)

				time.Sleep(testAccessTokenExp)

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))

				body = resp.Body()

				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(err).NotTo(HaveOccurred())

				cookiesAfterRefresh := rClient.GetClient().Jar.Cookies(jarURI)

				var accessCookieAfterRefresh string

				for _, cook := range cookiesAfterRefresh {
					if cook.Name == constant.AccessCookie {
						accessCookieAfterRefresh = cook.Value
					}
				}

				Expect(accessCookieLogin).NotTo(Equal(accessCookieAfterRefresh))
				accessTokenDecr, err = encryption.DecodeText(accessCookieAfterRefresh, testKey)
				Expect(err).NotTo(HaveOccurred())
				_, err = jwt.ParseSigned(accessTokenDecr, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())

				cookiesLogin = rClient.GetClient().Jar.Cookies(jarURI)

				for _, cook := range cookiesLogin {
					if cook.Name == constant.AccessCookie {
						cook.Value = accessTokenDecr
					}
				}

				rClient.GetClient().Jar.SetCookies(jarURI, cookiesLogin)

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))

				resp, err = rClient.R().Get(proxyAddress + logoutURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))

				rClient.SetRedirectPolicy(resty.NoRedirectPolicy())
				resp, _ = rClient.R().Get(proxyAddress)
				Expect(resp.StatusCode()).To(Equal(http.StatusSeeOther))
			},
		)
	})
})

var _ = Describe("Code Flow login/logout DisableLogoutAuth", func() {
	var (
		portNum      string
		proxyAddress string
		server       *http.Server
	)

	errGroup, _ := errgroup.WithContext(context.Background())

	AfterEach(func() {
		if server != nil {
			err := server.Shutdown(context.Background())
			Expect(err).NotTo(HaveOccurred())
		}

		if errGroup != nil {
			err := errGroup.Wait()
			Expect(err).NotTo(HaveOccurred())
		}
	})

	BeforeEach(func() {
		var (
			err             error
			upstreamSvcPort string
		)

		server, upstreamSvcPort = startAndWaitTestUpstream(errGroup, false, false, false)
		portNum, err = generateRandomPort()
		Expect(err).NotTo(HaveOccurred())

		proxyAddress = localURI + portNum

		proxyArgs := []string{
			"--discovery-url=" + idpRealmURI,
			"--openid-provider-timeout=300s",
			"--tls-openid-provider-ca-certificate=" + tlsCaCertificate,
			"--tls-openid-provider-client-certificate=" + tlsCertificate,
			"--tls-openid-provider-client-private-key=" + tlsPrivateKey,
			"--listen=" + allInterfaces + portNum,
			"--client-id=" + testClient,
			"--client-secret=" + testClientSecret,
			"--upstream-url=" + localURI + upstreamSvcPort,
			"--no-redirects=false",
			"--skip-access-token-clientid-check=true",
			"--skip-access-token-issuer-check=true",
			"--enable-idp-session-check=false",
			"--enable-logout-redirect=true",
			"--enable-id-token-cookie=true",
			"--post-logout-redirect-uri=https://" + testExternalURI,
			"--enable-default-deny=false",
			"--enable-default-deny-strict=false",
			"--resources=uri=/*|roles=uma_authorization,offline_access",
			"--openid-provider-retry-count=30",
			"--enable-refresh-tokens=true",
			"--encryption-key=" + testKey,
			"--secure-cookie=false",
			"--post-login-redirect-path=" + postLoginRedirectPath,
			"--enable-register-handler=true",
			"--enable-pkce=false",
			"--tls-cert=" + tlsCertificate,
			"--tls-private-key=" + tlsPrivateKey,
			"--upstream-ca=" + tlsCaCertificate,
			"--enable-encrypted-token=true",
			"--enable-logout-auth=false",
		}

		osArgs := make([]string, 0, 1+len(proxyArgs))
		osArgs = append(osArgs, os.Args[0])
		osArgs = append(osArgs, proxyArgs...)
		startAndWait(portNum, osArgs)
	})

	When("Performing standard login", func() {
		It(
			"should login with user/password and logout with redirect successfully",
			Label("code_flow"),
			Label("disable_logout_auth"),
			func(_ context.Context) {
				var err error

				rClient := resty.New()
				rClient.SetTLSClientConfig(&tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS13})
				resp := codeFlowLogin(rClient, proxyAddress, http.StatusOK, testUser, testPass)
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body := resp.Body()
				Expect(strings.Contains(string(body), postLoginRedirectPath)).To(BeTrue())
				Expect(err).NotTo(HaveOccurred())

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))

				//nolint:gosec
				rClient.SetTLSClientConfig(&tls.Config{InsecureSkipVerify: true})
				resp, err = rClient.R().Get(proxyAddress + logoutURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(strings.Contains(string(resp.Body()), testExternalURI)).To(BeTrue())

				rClient.SetRedirectPolicy(resty.NoRedirectPolicy())
				resp, _ = rClient.R().Get(proxyAddress)
				Expect(resp.StatusCode()).To(Equal(http.StatusSeeOther))
			},
		)
	})

	When("Performing logout with bad ID token", func() {
		It(
			"should fail on logout",
			Label("code_flow"),
			Label("enable_optional_encryption"),
			Label("fail_case"),
			func(_ context.Context) {
				var err error

				rClient := resty.New()
				rClient.SetTLSClientConfig(&tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS13})
				resp := codeFlowLogin(rClient, proxyAddress, http.StatusOK, testUser, testPass)
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))

				body := resp.Body()

				Expect(strings.Contains(string(body), postLoginRedirectPath)).To(BeTrue())

				jarURI, err := url.Parse(proxyAddress)
				Expect(err).NotTo(HaveOccurred())

				cookiesLogin := rClient.GetClient().Jar.Cookies(jarURI)

				var IDCookieLogin string

				for _, cook := range cookiesLogin {
					if cook.Name == constant.IDTokenCookie {
						IDCookieLogin = cook.Value
					}
				}

				IDTokenDescr, err := encryption.DecodeText(IDCookieLogin, testKey)
				Expect(err).NotTo(HaveOccurred())

				cookiesLogin = rClient.GetClient().Jar.Cookies(jarURI)

				for _, cook := range cookiesLogin {
					if cook.Name == constant.IDTokenCookie {
						cook.Value = IDTokenDescr
					}
				}

				rClient.GetClient().Jar.SetCookies(jarURI, cookiesLogin)

				resp, err = rClient.R().Get(proxyAddress + logoutURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.StatusCode()).To(Equal(http.StatusForbidden))

				rClient.SetRedirectPolicy(resty.NoRedirectPolicy())
				resp, _ = rClient.R().Get(proxyAddress)
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
			},
		)
	})
})

var _ = Describe("Code Flow login/logout compressed and encrypted ID token", func() {
	var (
		portNum      string
		proxyAddress string
		server       *http.Server
	)

	errGroup, _ := errgroup.WithContext(context.Background())

	AfterEach(func() {
		if server != nil {
			err := server.Shutdown(context.Background())
			Expect(err).NotTo(HaveOccurred())
		}

		if errGroup != nil {
			err := errGroup.Wait()
			Expect(err).NotTo(HaveOccurred())
		}
	})

	BeforeEach(func() {
		var (
			err             error
			upstreamSvcPort string
		)

		server, upstreamSvcPort = startAndWaitTestUpstream(errGroup, false, false, false)
		portNum, err = generateRandomPort()
		Expect(err).NotTo(HaveOccurred())

		proxyAddress = localURI + portNum

		proxyArgs := []string{
			"--discovery-url=" + idpRealmURI,
			"--openid-provider-timeout=300s",
			"--tls-openid-provider-ca-certificate=" + tlsCaCertificate,
			"--tls-openid-provider-client-certificate=" + tlsCertificate,
			"--tls-openid-provider-client-private-key=" + tlsPrivateKey,
			"--listen=" + allInterfaces + portNum,
			"--client-id=" + testClient,
			"--client-secret=" + testClientSecret,
			"--upstream-url=" + localURI + upstreamSvcPort,
			"--no-redirects=false",
			"--skip-access-token-clientid-check=true",
			"--skip-access-token-issuer-check=true",
			"--enable-idp-session-check=false",
			"--enable-logout-redirect=true",
			"--enable-id-token-cookie=true",
			"--post-logout-redirect-uri=https://" + testExternalURI,
			"--enable-default-deny=false",
			"--enable-default-deny-strict=false",
			"--resources=uri=/*|roles=uma_authorization,offline_access",
			"--openid-provider-retry-count=30",
			"--enable-refresh-tokens=true",
			"--encryption-key=" + testKey,
			"--secure-cookie=false",
			"--post-login-redirect-path=" + postLoginRedirectPath,
			"--enable-register-handler=true",
			"--enable-pkce=false",
			"--tls-cert=" + tlsCertificate,
			"--tls-private-key=" + tlsPrivateKey,
			"--upstream-ca=" + tlsCaCertificate,
			"--enable-encrypted-token=true",
			"--enable-logout-auth=false",
			"--enable-compress-token=true",
		}

		osArgs := make([]string, 0, 1+len(proxyArgs))
		osArgs = append(osArgs, os.Args[0])
		osArgs = append(osArgs, proxyArgs...)
		startAndWait(portNum, osArgs)
	})

	When("Performing standard login", func() {
		It(
			"should login with user/password and logout with redirect successfully",
			Label("code_flow"),
			Label("compressed_encrypted_id_token"),
			func(_ context.Context) {
				var err error

				rClient := resty.New()
				rClient.SetTLSClientConfig(&tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS13})
				resp := codeFlowLogin(rClient, proxyAddress, http.StatusOK, testUser, testPass)
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body := resp.Body()
				Expect(strings.Contains(string(body), postLoginRedirectPath)).To(BeTrue())
				Expect(err).NotTo(HaveOccurred())

				By("make another request with access token")

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))

				By("log out")
				//nolint:gosec
				rClient.SetTLSClientConfig(&tls.Config{InsecureSkipVerify: true})
				resp, err = rClient.R().Get(proxyAddress + logoutURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(strings.Contains(string(resp.Body()), testExternalURI)).To(BeTrue())

				rClient.SetRedirectPolicy(resty.NoRedirectPolicy())
				resp, _ = rClient.R().Get(proxyAddress)
				Expect(resp.StatusCode()).To(Equal(http.StatusSeeOther))
			},
		)
	})
})

var _ = Describe("Code Flow Request Upstream Compression", func() {
	var (
		portNum1      string
		proxyAddress1 string
		portNum2      string
		proxyAddress2 string
		server1       *http.Server
		server2       *http.Server
	)

	errGroup, _ := errgroup.WithContext(context.Background())

	AfterEach(func() {
		if server1 != nil {
			err := server1.Shutdown(context.Background())
			Expect(err).NotTo(HaveOccurred())
		}

		if server2 != nil {
			err := server2.Shutdown(context.Background())
			Expect(err).NotTo(HaveOccurred())
		}

		if errGroup != nil {
			err := errGroup.Wait()
			Expect(err).NotTo(HaveOccurred())
		}
	})

	BeforeEach(func() {
		var (
			err              error
			upstreamSvcPort1 string
			upstreamSvcPort2 string
		)

		server1, upstreamSvcPort1 = startAndWaitTestUpstream(errGroup, false, true, true)
		portNum1, err = generateRandomPort()
		Expect(err).NotTo(HaveOccurred())

		proxyAddress1 = localURI + portNum1

		server2, upstreamSvcPort2 = startAndWaitTestUpstream(errGroup, false, true, false)
		portNum2, err = generateRandomPort()
		Expect(err).NotTo(HaveOccurred())

		proxyAddress2 = localURI + portNum2

		proxyArgs1 := []string{
			"--discovery-url=" + idpRealmURI,
			"--openid-provider-timeout=300s",
			"--tls-openid-provider-ca-certificate=" + tlsCaCertificate,
			"--tls-openid-provider-client-certificate=" + tlsCertificate,
			"--tls-openid-provider-client-private-key=" + tlsPrivateKey,
			"--listen=" + allInterfaces + portNum1,
			"--client-id=" + testClient,
			"--client-secret=" + testClientSecret,
			"--upstream-url=" + localURI + upstreamSvcPort1,
			"--no-redirects=false",
			"--skip-access-token-clientid-check=true",
			"--skip-access-token-issuer-check=true",
			"--enable-idp-session-check=false",
			"--enable-default-deny=false",
			"--enable-default-deny-strict=false",
			"--resources=uri=/*|roles=uma_authorization,offline_access",
			"--openid-provider-retry-count=30",
			"--enable-refresh-tokens=true",
			"--encryption-key=" + testKey,
			"--secure-cookie=false",
			"--post-login-redirect-path=" + postLoginRedirectPath,
			"--enable-pkce=false",
			"--tls-cert=" + tlsCertificate,
			"--tls-private-key=" + tlsPrivateKey,
			"--upstream-ca=" + tlsCaCertificate,
			"--enable-encrypted-token=true",
			"--enable-compression=false",
			"--enable-request-upstream-compression=false",
		}

		proxyArgs2 := []string{
			"--discovery-url=" + idpRealmURI,
			"--openid-provider-timeout=300s",
			"--tls-openid-provider-ca-certificate=" + tlsCaCertificate,
			"--tls-openid-provider-client-certificate=" + tlsCertificate,
			"--tls-openid-provider-client-private-key=" + tlsPrivateKey,
			"--listen=" + allInterfaces + portNum2,
			"--client-id=" + testClient,
			"--client-secret=" + testClientSecret,
			"--upstream-url=" + localURI + upstreamSvcPort2,
			"--no-redirects=false",
			"--skip-access-token-clientid-check=true",
			"--skip-access-token-issuer-check=true",
			"--enable-idp-session-check=false",
			"--enable-default-deny=false",
			"--enable-default-deny-strict=false",
			"--resources=uri=/*|roles=uma_authorization,offline_access",
			"--openid-provider-retry-count=30",
			"--enable-refresh-tokens=true",
			"--encryption-key=" + testKey,
			"--secure-cookie=false",
			"--post-login-redirect-path=" + postLoginRedirectPath,
			"--enable-pkce=false",
			"--tls-cert=" + tlsCertificate,
			"--tls-private-key=" + tlsPrivateKey,
			"--upstream-ca=" + tlsCaCertificate,
			"--enable-encrypted-token=true",
			"--enable-compression=false",
			"--enable-request-upstream-compression=true",
		}

		osArgs1 := make([]string, 0, 1+len(proxyArgs1))
		osArgs1 = append(osArgs1, os.Args[0])
		osArgs1 = append(osArgs1, proxyArgs1...)
		osArgs2 := make([]string, 0, 1+len(proxyArgs2))
		osArgs2 = append(osArgs2, os.Args[0])
		osArgs2 = append(osArgs2, proxyArgs2...)

		startAndWait(portNum1, osArgs1)
		startAndWait(portNum2, osArgs2)
	})

	When("Performing request to compressed backend", func() {
		It(
			"should return backend compressed output",
			Label("code_flow"),
			Label("disable_request_upstream_compression"),
			func(_ context.Context) {
				var err error

				rClient := resty.New()
				rClient.SetHeader("Content-Type", "application/json")
				rClient.SetTLSClientConfig(&tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS13})
				resp := codeFlowLogin(rClient, proxyAddress1, http.StatusOK, testUser, testPass)
				enflated, err := io.ReadAll(flate.NewReader(bytes.NewReader(resp.Body())))
				Expect(err).NotTo(HaveOccurred())

				body := string(enflated)

				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				Expect(strings.Contains(body, postLoginRedirectPath)).To(BeTrue())
				Expect(err).NotTo(HaveOccurred())
			},
		)
	})

	When("Performing request to compressed backend", func() {
		It(
			"should return uncompressed output",
			Label("code_flow"),
			Label("enable_request_upstream_compression"),
			func(_ context.Context) {
				var err error

				rClient := resty.New()
				rClient.SetHeader("Content-Type", "application/json")
				rClient.SetTLSClientConfig(&tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS13})
				resp := codeFlowLogin(rClient, proxyAddress2, http.StatusOK, testUser, testPass)

				body := resp.Body()
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				Expect(strings.Contains(string(body), postLoginRedirectPath)).To(BeTrue())
				Expect(err).NotTo(HaveOccurred())
			},
		)
	})
})

var _ = Describe("Code Flow Accept-Encoding header", func() {
	var (
		portNum1      string
		proxyAddress1 string
		portNum2      string
		proxyAddress2 string
		server1       *http.Server
		server2       *http.Server
	)

	errGroup, _ := errgroup.WithContext(context.Background())

	AfterEach(func() {
		if server1 != nil {
			err := server1.Shutdown(context.Background())
			Expect(err).NotTo(HaveOccurred())
		}

		if server2 != nil {
			err := server2.Shutdown(context.Background())
			Expect(err).NotTo(HaveOccurred())
		}

		if errGroup != nil {
			err := errGroup.Wait()
			Expect(err).NotTo(HaveOccurred())
		}
	})

	BeforeEach(func() {
		var (
			err              error
			upstreamSvcPort1 string
			upstreamSvcPort2 string
		)

		server1, upstreamSvcPort1 = startAndWaitTestUpstream(errGroup, false, true, true)
		portNum1, err = generateRandomPort()
		Expect(err).NotTo(HaveOccurred())

		proxyAddress1 = localURI + portNum1

		server2, upstreamSvcPort2 = startAndWaitTestUpstream(errGroup, false, true, false)
		portNum2, err = generateRandomPort()
		Expect(err).NotTo(HaveOccurred())

		proxyAddress2 = localURI + portNum2

		proxyArgs1 := []string{
			"--discovery-url=" + idpRealmURI,
			"--openid-provider-timeout=300s",
			"--tls-openid-provider-ca-certificate=" + tlsCaCertificate,
			"--tls-openid-provider-client-certificate=" + tlsCertificate,
			"--tls-openid-provider-client-private-key=" + tlsPrivateKey,
			"--listen=" + allInterfaces + portNum1,
			"--client-id=" + testClient,
			"--client-secret=" + testClientSecret,
			"--upstream-url=" + localURI + upstreamSvcPort1,
			"--no-redirects=false",
			"--skip-access-token-clientid-check=true",
			"--skip-access-token-issuer-check=true",
			"--enable-idp-session-check=false",
			"--enable-default-deny=false",
			"--enable-default-deny-strict=false",
			"--resources=uri=/*|roles=uma_authorization,offline_access",
			"--openid-provider-retry-count=30",
			"--enable-refresh-tokens=true",
			"--encryption-key=" + testKey,
			"--secure-cookie=false",
			"--post-login-redirect-path=" + postLoginRedirectPath,
			"--enable-pkce=false",
			"--tls-cert=" + tlsCertificate,
			"--tls-private-key=" + tlsPrivateKey,
			"--upstream-ca=" + tlsCaCertificate,
			"--enable-encrypted-token=true",
			"--enable-compression=false",
			"--enable-request-upstream-compression=false",
			"--enable-accept-encoding-header=false",
		}

		proxyArgs2 := []string{
			"--discovery-url=" + idpRealmURI,
			"--openid-provider-timeout=300s",
			"--tls-openid-provider-ca-certificate=" + tlsCaCertificate,
			"--tls-openid-provider-client-certificate=" + tlsCertificate,
			"--tls-openid-provider-client-private-key=" + tlsPrivateKey,
			"--listen=" + allInterfaces + portNum2,
			"--client-id=" + testClient,
			"--client-secret=" + testClientSecret,
			"--upstream-url=" + localURI + upstreamSvcPort2,
			"--no-redirects=false",
			"--skip-access-token-clientid-check=true",
			"--skip-access-token-issuer-check=true",
			"--enable-idp-session-check=false",
			"--enable-default-deny=false",
			"--enable-default-deny-strict=false",
			"--resources=uri=/*|roles=uma_authorization,offline_access",
			"--openid-provider-retry-count=30",
			"--enable-refresh-tokens=true",
			"--encryption-key=" + testKey,
			"--secure-cookie=false",
			"--post-login-redirect-path=" + postLoginRedirectPath,
			"--enable-pkce=false",
			"--tls-cert=" + tlsCertificate,
			"--tls-private-key=" + tlsPrivateKey,
			"--upstream-ca=" + tlsCaCertificate,
			"--enable-encrypted-token=true",
			"--enable-compression=false",
			"--enable-request-upstream-compression=false",
			"--enable-accept-encoding-header=true",
		}

		osArgs1 := make([]string, 0, 1+len(proxyArgs1))
		osArgs1 = append(osArgs1, os.Args[0])
		osArgs1 = append(osArgs1, proxyArgs1...)
		osArgs2 := make([]string, 0, 1+len(proxyArgs2))
		osArgs2 = append(osArgs2, os.Args[0])
		osArgs2 = append(osArgs2, proxyArgs2...)

		startAndWait(portNum1, osArgs1)
		startAndWait(portNum2, osArgs2)
	})

	When("Performing request to compressed backend", func() {
		It(
			"should return backend compressed output",
			Label("code_flow"),
			Label("disable_accept_encoding_header"),
			func(_ context.Context) {
				var err error

				rClient := resty.New()
				rClient.SetHeader("Content-Type", "application/json")
				rClient.SetTLSClientConfig(&tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS13})
				resp := codeFlowLogin(rClient, proxyAddress1, http.StatusOK, testUser, testPass)
				compressed, err := io.ReadAll(flate.NewReader(bytes.NewReader(resp.Body())))
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Content-Encoding")).To(Equal(testCompressionType))

				body := string(compressed)

				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				Expect(strings.Contains(body, postLoginRedirectPath)).To(BeTrue())
				Expect(err).NotTo(HaveOccurred())
			},
		)
	})

	When("Performing request with Accept-Encoding header to compressed backend", func() {
		It(
			"should return compressed output",
			Label("code_flow"),
			Label("enable_accept_encoding_header"),
			func(_ context.Context) {
				var err error

				rClient := resty.New()

				By("make request with Accept-Encoding: deflate")

				rClient.SetHeader("Content-Type", "application/json")
				rClient.SetHeader("Accept-Encoding", testCompressionType)
				rClient.SetTLSClientConfig(&tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS13})
				resp := codeFlowLogin(rClient, proxyAddress2, http.StatusOK, testUser, testPass)
				compressed, err := io.ReadAll(flate.NewReader(bytes.NewReader(resp.Body())))
				Expect(err).NotTo(HaveOccurred())

				body := string(compressed)

				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				Expect(resp.Header().Get("Content-Encoding")).To(Equal(testCompressionType))
				Expect(strings.Contains(body, postLoginRedirectPath)).To(BeTrue())
				Expect(err).NotTo(HaveOccurred())

				body = string(compressed)

				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				Expect(strings.Contains(body, postLoginRedirectPath)).To(BeTrue())
				Expect(err).NotTo(HaveOccurred())
			},
		)
	})
})

var _ = Describe("Code Flow login/logout compression Auth Scheme Cookie", func() {
	var (
		portNum      string
		proxyAddress string
		server       *http.Server
	)

	errGroup, _ := errgroup.WithContext(context.Background())

	AfterEach(func() {
		if server != nil {
			err := server.Shutdown(context.Background())
			Expect(err).NotTo(HaveOccurred())
		}

		if errGroup != nil {
			err := errGroup.Wait()
			Expect(err).NotTo(HaveOccurred())
		}
	})

	BeforeEach(func() {
		var (
			err             error
			upstreamSvcPort string
		)

		server, upstreamSvcPort = startAndWaitTestUpstream(errGroup, false, false, false)
		portNum, err = generateRandomPort()
		Expect(err).NotTo(HaveOccurred())

		proxyAddress = localURI + portNum

		proxyArgs := []string{
			"--discovery-url=" + idpRealmURI,
			"--openid-provider-timeout=300s",
			"--tls-openid-provider-ca-certificate=" + tlsCaCertificate,
			"--tls-openid-provider-client-certificate=" + tlsCertificate,
			"--tls-openid-provider-client-private-key=" + tlsPrivateKey,
			"--listen=" + allInterfaces + portNum,
			"--client-id=" + testClient,
			"--client-secret=" + testClientSecret,
			"--upstream-url=" + localURI + upstreamSvcPort,
			"--no-redirects=false",
			"--skip-access-token-clientid-check=true",
			"--skip-access-token-issuer-check=true",
			"--enable-idp-session-check=false",
			"--enable-default-deny=false",
			"--enable-default-deny-strict=false",
			"--resources=uri=/*|roles=uma_authorization,offline_access",
			"--resources=uri=" + testPath + "|no-redirect=true",
			"--openid-provider-retry-count=30",
			"--enable-refresh-tokens=true",
			"--encryption-key=" + testKey,
			"--secure-cookie=false",
			"--post-login-redirect-path=" + postLoginRedirectPath,
			"--enable-register-handler=true",
			"--enable-encrypted-token=false",
			"--enable-id-token-cookie=true",
			"--enable-user-info-claims=true",
			"--add-claims=email_verified",
			"--add-claims=email",
			"--enable-pkce=false",
			"--tls-cert=" + tlsCertificate,
			"--tls-private-key=" + tlsPrivateKey,
			"--upstream-ca=" + tlsCaCertificate,
			"--enable-compress-token=true",
			"--compress-token-only-auth-scheme=cookie",
			"--enable-logout-redirect=true",
			"--post-logout-redirect-uri=https://" + testExternalURI,
			"--verbose=true",
		}

		osArgs := make([]string, 0, 1+len(proxyArgs))
		osArgs = append(osArgs, os.Args[0])
		osArgs = append(osArgs, proxyArgs...)
		startAndWait(portNum, osArgs)
	})

	When("Performing standard login", func() {
		It(
			"should login with user/password and logout successfully",
			Label("code_flow"),
			Label("compression_auth_scheme"),
			Label("auth_scheme_cookie"),
			func(_ context.Context) {
				var err error

				rClient := resty.New()
				rClient.SetTLSClientConfig(&tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS13})
				noCookieClient := rClient.Clone()
				resp := codeFlowLogin(rClient, proxyAddress, http.StatusOK, testUser, testPass)
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body := resp.Body()
				Expect(strings.Contains(string(body), postLoginRedirectPath)).To(BeTrue())

				jarURI, err := url.Parse(proxyAddress)
				Expect(err).NotTo(HaveOccurred())

				cookiesLogin := rClient.GetClient().Jar.Cookies(jarURI)

				var (
					accessCookieLogin  string
					refreshCookieLogin string
				)

				for _, cook := range cookiesLogin {
					if cook.Name == constant.AccessCookie {
						accessCookieLogin = cook.Value
					}

					if cook.Name == constant.RefreshCookie {
						refreshCookieLogin = cook.Value
					}
				}

				accessCookieLogin, err = session.DecompressToken(accessCookieLogin)
				Expect(err).NotTo(HaveOccurred())
				_, err = jwt.ParseSigned(accessCookieLogin, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())

				refreshCookieLogin, err = session.DecryptAndDecompressToken(refreshCookieLogin, testKey)
				Expect(err).NotTo(HaveOccurred())
				_, err = jwt.ParseSigned(refreshCookieLogin, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())

				time.Sleep(testAccessTokenExp)

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(err).NotTo(HaveOccurred())

				cookiesAfterRefresh := rClient.GetClient().Jar.Cookies(jarURI)

				var (
					accessCookieAfterRefresh  string
					refreshCookieAfterRefresh string
					testCookie                string
				)

				for _, cook := range cookiesAfterRefresh {
					if cook.Name == constant.AccessCookie {
						accessCookieAfterRefresh = cook.Value
					}

					if cook.Name == constant.RefreshCookie {
						refreshCookieAfterRefresh = cook.Value
					}

					if cook.Name == testCookieValue {
						testCookie = cook.Value
					}
				}

				Expect(testCookie).To(Equal("test_value"))

				accessCookieAfterRefresh, err = session.DecompressToken(accessCookieAfterRefresh)
				Expect(err).NotTo(HaveOccurred())
				_, err = jwt.ParseSigned(accessCookieAfterRefresh, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())
				Expect(accessCookieLogin).NotTo(Equal(accessCookieAfterRefresh))

				refreshCookieAfterRefresh, err = session.DecryptAndDecompressToken(refreshCookieAfterRefresh, testKey)
				Expect(err).NotTo(HaveOccurred())
				_, err = jwt.ParseSigned(refreshCookieAfterRefresh, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))

				body = resp.Body()

				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())

				resp, err = noCookieClient.R().SetAuthToken(accessCookieAfterRefresh).Get(proxyAddress + testPath)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))

				body = resp.Body()

				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(strings.Contains(string(body), testPath)).To(BeTrue())

				resp, err = noCookieClient.R().SetAuthToken(accessCookieAfterRefresh).Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))

				body = resp.Body()

				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())

				//nolint:gosec
				rClient.SetTLSClientConfig(&tls.Config{InsecureSkipVerify: true})
				resp, err = rClient.R().Get(proxyAddress + logoutURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))

				rClient.SetRedirectPolicy(resty.NoRedirectPolicy())
				resp, _ = rClient.R().Get(proxyAddress)
				Expect(resp.StatusCode()).To(Equal(http.StatusSeeOther))
			},
		)
	})
})

var _ = Describe("Code Flow login/logout compression Auth Scheme Bearer", func() {
	var (
		portNum      string
		proxyAddress string
		server       *http.Server
	)

	errGroup, _ := errgroup.WithContext(context.Background())

	AfterEach(func() {
		if server != nil {
			err := server.Shutdown(context.Background())
			Expect(err).NotTo(HaveOccurred())
		}

		if errGroup != nil {
			err := errGroup.Wait()
			Expect(err).NotTo(HaveOccurred())
		}
	})

	BeforeEach(func() {
		var (
			err             error
			upstreamSvcPort string
		)

		server, upstreamSvcPort = startAndWaitTestUpstream(errGroup, false, false, false)
		portNum, err = generateRandomPort()
		Expect(err).NotTo(HaveOccurred())

		proxyAddress = localURI + portNum

		proxyArgs := []string{
			"--discovery-url=" + idpRealmURI,
			"--openid-provider-timeout=300s",
			"--tls-openid-provider-ca-certificate=" + tlsCaCertificate,
			"--tls-openid-provider-client-certificate=" + tlsCertificate,
			"--tls-openid-provider-client-private-key=" + tlsPrivateKey,
			"--listen=" + allInterfaces + portNum,
			"--client-id=" + testClient,
			"--client-secret=" + testClientSecret,
			"--upstream-url=" + localURI + upstreamSvcPort,
			"--no-redirects=false",
			"--skip-access-token-clientid-check=true",
			"--skip-access-token-issuer-check=true",
			"--enable-idp-session-check=false",
			"--enable-default-deny=false",
			"--enable-default-deny-strict=false",
			"--resources=uri=/*|roles=uma_authorization,offline_access",
			"--resources=uri=" + testPath + "|no-redirect=true",
			"--openid-provider-retry-count=30",
			"--enable-refresh-tokens=true",
			"--encryption-key=" + testKey,
			"--secure-cookie=false",
			"--post-login-redirect-path=" + postLoginRedirectPath,
			"--enable-register-handler=true",
			"--enable-encrypted-token=false",
			"--enable-id-token-cookie=true",
			"--enable-user-info-claims=true",
			"--add-claims=email_verified",
			"--add-claims=email",
			"--enable-pkce=false",
			"--tls-cert=" + tlsCertificate,
			"--tls-private-key=" + tlsPrivateKey,
			"--upstream-ca=" + tlsCaCertificate,
			"--enable-compress-token=true",
			"--compress-token-only-auth-scheme=bearer",
			"--enable-logout-redirect=true",
			"--post-logout-redirect-uri=https://" + testExternalURI,
			"--verbose=true",
		}

		osArgs := make([]string, 0, 1+len(proxyArgs))
		osArgs = append(osArgs, os.Args[0])
		osArgs = append(osArgs, proxyArgs...)
		startAndWait(portNum, osArgs)
	})

	When("Performing standard login", func() {
		It(
			"should login with user/password and logout successfully",
			Label("code_flow"),
			Label("compression_auth_scheme"),
			Label("auth_scheme_bearer"),
			func(_ context.Context) {
				var err error

				rClient := resty.New()
				rClient.SetTLSClientConfig(&tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS13})
				noCookieClient := rClient.Clone()
				resp := codeFlowLogin(rClient, proxyAddress, http.StatusOK, testUser, testPass)
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body := resp.Body()
				Expect(strings.Contains(string(body), postLoginRedirectPath)).To(BeTrue())

				jarURI, err := url.Parse(proxyAddress)
				Expect(err).NotTo(HaveOccurred())

				cookiesLogin := rClient.GetClient().Jar.Cookies(jarURI)

				var (
					accessCookieLogin  string
					refreshCookieLogin string
				)

				for _, cook := range cookiesLogin {
					if cook.Name == constant.AccessCookie {
						accessCookieLogin = cook.Value
					}

					if cook.Name == constant.RefreshCookie {
						refreshCookieLogin = cook.Value
					}
				}

				_, err = jwt.ParseSigned(accessCookieLogin, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())

				refreshCookieLogin, err = encryption.DecodeText(refreshCookieLogin, testKey)
				Expect(err).NotTo(HaveOccurred())
				_, err = jwt.ParseSigned(refreshCookieLogin, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())

				time.Sleep(testAccessTokenExp)

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(err).NotTo(HaveOccurred())

				cookiesAfterRefresh := rClient.GetClient().Jar.Cookies(jarURI)

				var (
					accessCookieAfterRefresh  string
					refreshCookieAfterRefresh string
					testCookie                string
				)

				for _, cook := range cookiesAfterRefresh {
					if cook.Name == constant.AccessCookie {
						accessCookieAfterRefresh = cook.Value
					}

					if cook.Name == constant.RefreshCookie {
						refreshCookieAfterRefresh = cook.Value
					}

					if cook.Name == testCookieValue {
						testCookie = cook.Value
					}
				}

				Expect(testCookie).To(Equal("test_value"))

				_, err = jwt.ParseSigned(accessCookieAfterRefresh, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())
				Expect(accessCookieLogin).NotTo(Equal(accessCookieAfterRefresh))

				refreshCookieAfterRefresh, err = encryption.DecodeText(refreshCookieAfterRefresh, testKey)
				Expect(err).NotTo(HaveOccurred())
				_, err = jwt.ParseSigned(refreshCookieAfterRefresh, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))

				body = resp.Body()

				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())

				bufPool := utils.NewLimitedBufferPool(100)
				accessCookieAfterRefresh, err = session.CompressToken(accessCookieAfterRefresh, bufPool)
				Expect(err).NotTo(HaveOccurred())

				resp, err = noCookieClient.R().SetAuthToken(accessCookieAfterRefresh).Get(proxyAddress + testPath)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))

				body = resp.Body()

				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(strings.Contains(string(body), testPath)).To(BeTrue())

				resp, err = noCookieClient.R().SetAuthToken(accessCookieAfterRefresh).Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))

				body = resp.Body()

				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())

				//nolint:gosec
				rClient.SetTLSClientConfig(&tls.Config{InsecureSkipVerify: true})
				resp, err = rClient.R().Get(proxyAddress + logoutURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))

				rClient.SetRedirectPolicy(resty.NoRedirectPolicy())
				resp, _ = rClient.R().Get(proxyAddress)
				Expect(resp.StatusCode()).To(Equal(http.StatusSeeOther))
			},
		)
	})
})

var _ = Describe("Code Flow login/logout compression and encrypted Auth Scheme Bearer", func() {
	var (
		portNum      string
		proxyAddress string
		server       *http.Server
	)

	errGroup, _ := errgroup.WithContext(context.Background())

	AfterEach(func() {
		if server != nil {
			err := server.Shutdown(context.Background())
			Expect(err).NotTo(HaveOccurred())
		}

		if errGroup != nil {
			err := errGroup.Wait()
			Expect(err).NotTo(HaveOccurred())
		}
	})

	BeforeEach(func() {
		var (
			err             error
			upstreamSvcPort string
		)

		server, upstreamSvcPort = startAndWaitTestUpstream(errGroup, false, false, false)
		portNum, err = generateRandomPort()
		Expect(err).NotTo(HaveOccurred())

		proxyAddress = localURI + portNum

		proxyArgs := []string{
			"--discovery-url=" + idpRealmURI,
			"--openid-provider-timeout=300s",
			"--tls-openid-provider-ca-certificate=" + tlsCaCertificate,
			"--tls-openid-provider-client-certificate=" + tlsCertificate,
			"--tls-openid-provider-client-private-key=" + tlsPrivateKey,
			"--listen=" + allInterfaces + portNum,
			"--client-id=" + testClient,
			"--client-secret=" + testClientSecret,
			"--upstream-url=" + localURI + upstreamSvcPort,
			"--no-redirects=false",
			"--skip-access-token-clientid-check=true",
			"--skip-access-token-issuer-check=true",
			"--enable-idp-session-check=false",
			"--enable-default-deny=false",
			"--enable-default-deny-strict=false",
			"--resources=uri=/*|roles=uma_authorization,offline_access",
			"--resources=uri=" + testPath + "|no-redirect=true",
			"--openid-provider-retry-count=30",
			"--enable-refresh-tokens=true",
			"--encryption-key=" + testKey,
			"--secure-cookie=false",
			"--post-login-redirect-path=" + postLoginRedirectPath,
			"--enable-register-handler=true",
			"--enable-encrypted-token=true",
			"--enable-id-token-cookie=true",
			"--enable-user-info-claims=true",
			"--add-claims=email_verified",
			"--add-claims=email",
			"--enable-pkce=false",
			"--tls-cert=" + tlsCertificate,
			"--tls-private-key=" + tlsPrivateKey,
			"--upstream-ca=" + tlsCaCertificate,
			"--enable-compress-token=true",
			"--compress-token-only-auth-scheme=bearer",
			"--enable-logout-redirect=true",
			"--post-logout-redirect-uri=https://" + testExternalURI,
			"--verbose=true",
		}

		osArgs := make([]string, 0, 1+len(proxyArgs))
		osArgs = append(osArgs, os.Args[0])
		osArgs = append(osArgs, proxyArgs...)
		startAndWait(portNum, osArgs)
	})

	When("Performing standard login", func() {
		It(
			"should login with user/password and logout successfully",
			Label("code_flow"),
			Label("compression_auth_scheme"),
			Label("auth_scheme_bearer"),
			func(_ context.Context) {
				var err error

				rClient := resty.New()
				rClient.SetTLSClientConfig(&tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS13})
				noCookieClient := rClient.Clone()
				resp := codeFlowLogin(rClient, proxyAddress, http.StatusOK, testUser, testPass)
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body := resp.Body()
				Expect(strings.Contains(string(body), postLoginRedirectPath)).To(BeTrue())

				jarURI, err := url.Parse(proxyAddress)
				Expect(err).NotTo(HaveOccurred())

				cookiesLogin := rClient.GetClient().Jar.Cookies(jarURI)

				var (
					accessCookieLogin  string
					refreshCookieLogin string
				)

				for _, cook := range cookiesLogin {
					if cook.Name == constant.AccessCookie {
						accessCookieLogin = cook.Value
					}

					if cook.Name == constant.RefreshCookie {
						refreshCookieLogin = cook.Value
					}
				}

				accessCookieLogin, err = encryption.DecodeText(accessCookieLogin, testKey)
				Expect(err).NotTo(HaveOccurred())
				_, err = jwt.ParseSigned(accessCookieLogin, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())

				refreshCookieLogin, err = encryption.DecodeText(refreshCookieLogin, testKey)
				Expect(err).NotTo(HaveOccurred())
				_, err = jwt.ParseSigned(refreshCookieLogin, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())

				time.Sleep(testAccessTokenExp)

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))
				body = resp.Body()
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(err).NotTo(HaveOccurred())

				cookiesAfterRefresh := rClient.GetClient().Jar.Cookies(jarURI)

				var (
					accessCookieAfterRefresh  string
					refreshCookieAfterRefresh string
					testCookie                string
				)

				for _, cook := range cookiesAfterRefresh {
					if cook.Name == constant.AccessCookie {
						accessCookieAfterRefresh = cook.Value
					}

					if cook.Name == constant.RefreshCookie {
						refreshCookieAfterRefresh = cook.Value
					}

					if cook.Name == testCookieValue {
						testCookie = cook.Value
					}
				}

				Expect(testCookie).To(Equal("test_value"))

				accessCookieAfterRefresh, err = encryption.DecodeText(accessCookieAfterRefresh, testKey)
				Expect(err).NotTo(HaveOccurred())

				_, err = jwt.ParseSigned(accessCookieAfterRefresh, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())
				Expect(accessCookieLogin).NotTo(Equal(accessCookieAfterRefresh))

				refreshCookieAfterRefresh, err = encryption.DecodeText(refreshCookieAfterRefresh, testKey)
				Expect(err).NotTo(HaveOccurred())

				_, err = jwt.ParseSigned(refreshCookieAfterRefresh, constant.SignatureAlgs[:])
				Expect(err).NotTo(HaveOccurred())

				resp, err = rClient.R().Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))

				body = resp.Body()

				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())

				bufPool := utils.NewLimitedBufferPool(100)
				accessCookieAfterRefresh, err = session.EncryptAndCompressToken(
					accessCookieAfterRefresh,
					testKey,
					bufPool,
				)
				Expect(err).NotTo(HaveOccurred())

				resp, err = noCookieClient.R().SetAuthToken(accessCookieAfterRefresh).Get(proxyAddress + testPath)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))

				body = resp.Body()

				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(strings.Contains(string(body), testPath)).To(BeTrue())

				resp, err = noCookieClient.R().SetAuthToken(accessCookieAfterRefresh).Get(proxyAddress + anyURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.Header().Get("Proxy-Accepted")).To(Equal("true"))

				body = resp.Body()

				Expect(resp.StatusCode()).To(Equal(http.StatusOK))
				Expect(strings.Contains(string(body), anyURI)).To(BeTrue())

				//nolint:gosec
				rClient.SetTLSClientConfig(&tls.Config{InsecureSkipVerify: true})
				resp, err = rClient.R().Get(proxyAddress + logoutURI)
				Expect(err).NotTo(HaveOccurred())
				Expect(resp.StatusCode()).To(Equal(http.StatusOK))

				rClient.SetRedirectPolicy(resty.NoRedirectPolicy())
				resp, _ = rClient.R().Get(proxyAddress)
				Expect(resp.StatusCode()).To(Equal(http.StatusSeeOther))
			},
		)
	})
})
