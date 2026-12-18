/*
Copyright 2015 All rights reserved.
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package utils

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	oidc3 "github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/gogatekeeper/gatekeeper/pkg/apperrors"
	"github.com/gogatekeeper/gatekeeper/pkg/constant"
	"github.com/gogatekeeper/gatekeeper/pkg/proxy/metrics"
	"github.com/gogatekeeper/gatekeeper/pkg/proxy/models"
	"github.com/urfave/cli/v2"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"golang.org/x/oauth2"
	"golang.org/x/sync/errgroup"
)

//nolint:gochecknoglobals
var (
	AllHTTPMethods = []string{
		http.MethodDelete,
		http.MethodGet,
		http.MethodHead,
		http.MethodOptions,
		http.MethodPatch,
		http.MethodPost,
		http.MethodPut,
		http.MethodTrace,
	}
	symbolsFilter = regexp.MustCompilePOSIX("[_$><\\[\\].,\\+-/'%^&*()!\\\\]+")

	hexCharsTable = [256]bool{
		'0': true,
		'1': true,
		'2': true,
		'3': true,
		'4': true,
		'5': true,
		'6': true,
		'7': true,
		'8': true,
		'9': true,
		'A': true,
		'B': true,
		'C': true,
		'D': true,
		'E': true,
		'F': true,
		'a': true,
		'b': true,
		'c': true,
		'd': true,
		'e': true,
		'f': true,
	}
)

type UnescapeError string

func (e UnescapeError) Error() string {
	return "problem unescaping string: " + strconv.Quote(string(e))
}

func GetRequestHostURL(req *http.Request) string {
	scheme := constant.UnsecureScheme

	if req.TLS != nil {
		scheme = constant.SecureScheme
	}

	redirect := fmt.Sprintf("%s://%s",
		DefaultTo(req.Header.Get(constant.HeaderXForwardedProto), scheme),
		DefaultTo(req.Header.Get(constant.HeaderXForwardedHost), req.Host))

	return redirect
}

func DecodeKeyPairs(list []string) (map[string]string, error) {
	keyPairs := make(map[string]string)

	for _, pair := range list {
		items := strings.Split(pair, "=")

		if len(items) < 2 || items[0] == "" {
			return keyPairs, fmt.Errorf("invalid tag '%s' should be key=pair", pair)
		}

		keyPairs[items[0]] = strings.Join(items[1:], "=")
	}

	return keyPairs, nil
}

func IsValidHTTPMethod(method string) bool {
	return slices.Contains(AllHTTPMethods, method)
}

func DefaultTo(v, d string) string {
	if v != "" {
		return v
	}

	return d
}

func FileExists(fileRoot, filename string) bool {
	if fileRoot != "" {
		root, err := os.OpenRoot(fileRoot)
		if err != nil {
			return false
		}

		defer root.Close()

		_, err = root.Stat(filename)
		if err != nil {
			if os.IsNotExist(err) {
				return false
			}
		}

		return true
	}

	_, err := os.Stat(filename)
	if err != nil {
		if os.IsNotExist(err) {
			return false
		}
	}

	return true
}

func HasAccess(need map[string]bool, have []string, all bool) bool {
	if len(need) == 0 {
		return true
	}

	var matched int

	for _, x := range have {
		_, found := need[x]
		if found && !all {
			return true
		}

		if found {
			matched++
		}

		if matched == len(need) {
			return true
		}
	}

	return false
}

func ContainsSubString(value string, list []string) bool {
	return slices.ContainsFunc(list, func(val string) bool {
		return strings.Contains(value, val)
	})
}

// TryDialEndpoint dials the upstream endpoint via plain HTTP.
func TryDialEndpoint(location *url.URL, tlsConfig *tls.Config) (net.Conn, error) {
	switch dialAddress := DialAddress(location); location.Scheme {
	case constant.UnsecureScheme:
		return net.Dial("tcp", dialAddress)
	default:
		return tls.Dial("tcp", dialAddress, tlsConfig)
	}
}

func IsUpgradedConnection(req *http.Request) bool {
	return req.Header.Get(constant.HeaderUpgrade) != ""
}

// TransferBytes transfers bytes between the sink and source.
func TransferBytes(src io.Reader, dest io.Writer) (int64, error) {
	return io.Copy(dest, src)
}

// TryUpdateConnection attempt to upgrade the connection to a http pdy stream.
//
//nolint:cyclop
func TryUpdateConnection(
	logger *zap.Logger,
	req *http.Request,
	writer http.ResponseWriter,
	endpoint *url.URL,
	tlsConfig *tls.Config,
) error {
	server, err := TryDialEndpoint(endpoint, tlsConfig)
	if err != nil {
		return err
	}

	defer server.Close()

	hijacker, assertOk := writer.(http.Hijacker)

	if !assertOk {
		return apperrors.ErrHijackerMethodMissing
	}

	client, _, err := hijacker.Hijack()
	if err != nil {
		return err
	}

	err = req.Write(server)
	if err != nil {
		return err
	}

	headerBytes := make([]byte, constant.HTTPStatusHeaderLen)

	_, err = server.Read(headerBytes)
	if err != nil {
		return err
	}

	_, err = client.Write(headerBytes)
	if err != nil {
		return err
	}

	if !bytes.Contains(headerBytes, []byte(constant.SwitchProtoHeader)) {
		_, err = client.Write([]byte(constant.CRLF))
		if err != nil {
			return err
		}

		return apperrors.ErrConnectionUpgrade
	}

	errGroup, ctx := errgroup.WithContext(context.Background())

	errGroup.Go(func() error {
		logger.Debug(
			"opening stream from backend to client",
			zap.String("backend_ip", server.RemoteAddr().String()),
			zap.String("client_ip", client.RemoteAddr().String()),
		)

		metrics.WebsocketConnectionMetric.WithLabelValues(
			"",
			"backend_to_client",
		).Inc()

		_, err = TransferBytes(server, client)
		if err != nil {
			logger.Error(apperrors.ErrBackendToClientStream.Error(), zap.Error(err))
		}

		metrics.WebsocketConnectionMetric.WithLabelValues(
			"",
			"backend_to_client",
		).Dec()

		logger.Debug(
			"closing stream routine from backend to client",
			zap.String("backend_ip", server.RemoteAddr().String()),
			zap.String("client_ip", client.RemoteAddr().String()),
		)

		err := server.Close()
		if err != nil && !errors.Is(err, net.ErrClosed) {
			logger.Error("problem closing backend", zap.Error(err))
		}

		err = client.Close()
		if err != nil && !errors.Is(err, net.ErrClosed) {
			logger.Error("problem closing client", zap.Error(err))
		}

		return err
	})

	errGroup.Go(func() error {
		logger.Debug(
			"opening stream from client to backend",
			zap.String("backend_ip", server.RemoteAddr().String()),
			zap.String("client_ip", client.RemoteAddr().String()),
		)

		metrics.WebsocketConnectionMetric.WithLabelValues(
			server.RemoteAddr().String(),
			"client_to_backend",
		).Inc()

		_, err = TransferBytes(client, server)
		if err != nil {
			logger.Error(apperrors.ErrClientToBackendStream.Error(), zap.Error(err))
		}

		metrics.WebsocketConnectionMetric.WithLabelValues(
			server.RemoteAddr().String(),
			"client_to_backend",
		).Dec()

		logger.Debug(
			"closing stream routine from client to backend",
			zap.String("backend_ip", server.RemoteAddr().String()),
			zap.String("client_ip", client.RemoteAddr().String()),
		)

		err := server.Close()
		if err != nil && !errors.Is(err, net.ErrClosed) {
			logger.Error("problem closing backend", zap.Error(err))
		}

		err = client.Close()
		if err != nil && !errors.Is(err, net.ErrClosed) {
			logger.Error("problem closing client", zap.Error(err))
		}

		return err
	})

	<-ctx.Done()

	return nil
}

// DialAddress extracts the dial address from the url.
func DialAddress(location *url.URL) string {
	items := strings.Split(location.Host, ":")

	locationItems := 2
	if len(items) != locationItems {
		switch location.Scheme {
		case constant.UnsecureScheme:
			return location.Host + ":80"
		default:
			return location.Host + ":443"
		}
	}

	return location.Host
}

func ToHeader(v string) string {
	symbols := symbolsFilter.Split(v, -1)
	list := make([]string, 0, len(symbols))

	// step: filter out any symbols and convert to dashes
	for _, x := range symbols {
		list = append(list, Capitalize(x))
	}

	return strings.Join(list, "-")
}

func ToXHeader(v string) string {
	return "X-Auth-" + ToHeader(v)
}

// Capitalize capitalizes the first letter of a word.
func Capitalize(word string) string {
	if word == "" {
		return ""
	}

	r, n := utf8.DecodeRuneInString(word)

	return string(unicode.ToUpper(r)) + word[n:]
}

// MergeMaps simples copies the keys from source to destination.
func MergeMaps(dest, source map[string]string) map[string]string {
	maps.Copy(dest, source)
	return dest
}

// GetWithin calculates a duration of x percent of the time period, i.e. something
// expires in 1 hours, get me a duration within 80%.
func GetWithin(expires time.Time, within float64) time.Duration {
	left := expires.UTC().Sub(time.Now().UTC()).Seconds()

	if left <= 0 {
		return time.Duration(0)
	}

	seconds := int(left * within)

	return time.Duration(seconds) * time.Second
}

// PrintError display the command line usage and error.
func PrintError(message string, args ...any) cli.ExitCoder {
	return cli.Exit(fmt.Sprintf("[error] "+message, args...), 1)
}

// RealIP retrieves the client ip address from a http request.
func RealIP(req *http.Request) string {
	rAddr := req.RemoteAddr

	if ip := req.Header.Get(constant.HeaderXForwardedFor); ip != "" {
		rAddr = strings.Split(ip, ", ")[0]
	} else if ip := req.Header.Get(constant.HeaderXRealIP); ip != "" {
		rAddr = ip
	} else {
		rAddr, _, _ = net.SplitHostPort(rAddr)
	}

	return rAddr
}

func GenerateHmac(req *http.Request, encKey string) (string, error) {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return "", err
	}

	stringToSign := fmt.Sprintf(
		"%s\n%s%s\n%s;%s;%s",
		req.Method,
		req.URL.Path,
		req.URL.RawQuery,
		req.Header.Get(constant.AuthorizationHeader),
		req.Host,
		sha256.Sum256(body),
	)

	mac := hmac.New(sha256.New, []byte(encKey))
	mac.Write([]byte(stringToSign))
	reqHmac := mac.Sum(nil)
	hexHmac := hex.EncodeToString(reqHmac)

	return hexHmac, nil
}

// WithOAuthURI returns the oauth uri.
func WithOAuthURI(baseURI string, oauthURI string) func(uri string) string {
	return func(uri string) string {
		uri = strings.TrimPrefix(uri, "/")
		if baseURI != "" {
			oauthURI = strings.TrimPrefix(oauthURI, "/")
			return fmt.Sprintf("%s/%s/%s", baseURI, oauthURI, uri)
		}

		return fmt.Sprintf("%s/%s", oauthURI, uri)
	}
}

func VerifyToken(
	ctx context.Context,
	provider *oidc3.Provider,
	rawToken string,
	clientID string,
	skipClientIDCheck bool,
	skipIssuerCheck bool,
) (*oidc3.IDToken, error) {
	// This verifier with this configuration checks only signatures
	// we want to know if we are using valid token
	// bad is that Verify method doesn't check first signatures, so
	// we have to do it like this
	verifier := provider.Verifier(
		&oidc3.Config{
			ClientID:          clientID,
			SkipClientIDCheck: true,
			SkipIssuerCheck:   true,
			SkipExpiryCheck:   true,
		},
	)

	_, err := verifier.Verify(ctx, rawToken)
	if err != nil {
		return nil, errors.Join(apperrors.ErrTokenSignature, err)
	}

	// Now doing expiration check
	verifier = provider.Verifier(
		&oidc3.Config{
			ClientID:          clientID,
			SkipClientIDCheck: skipClientIDCheck,
			SkipIssuerCheck:   skipIssuerCheck,
			SkipExpiryCheck:   false,
		},
	)

	oToken, err := verifier.Verify(ctx, rawToken)
	if err != nil {
		return nil, err
	}

	return oToken, nil
}

func ParseRefreshToken(rawRefreshToken string) (*jwt.Claims, error) {
	refreshToken, err := jwt.ParseSigned(rawRefreshToken, constant.SignatureAlgs[:])
	if err != nil {
		return nil, err
	}

	stdRefreshClaims := &jwt.Claims{}

	err = refreshToken.UnsafeClaimsWithoutVerification(stdRefreshClaims)
	if err != nil {
		return nil, err
	}

	return stdRefreshClaims, nil
}

// GetRefreshedToken attempts to refresh the access token, returning the parsed token, optionally with a renewed
// refresh token and the time the access and refresh tokens expire
//
// NOTE: we may be able to extract the specific (non-standard) claim refresh_expires_in and refresh_expires
// from response.RawBody.
// When not available, keycloak provides us with the same (for now) expiry value for ID token.
func GetRefreshedToken(
	ctx context.Context,
	conf *oauth2.Config,
	httpClient *http.Client,
	oldRefreshToken string,
	enableIDTokenCookie bool,
) (jwt.JSONWebToken, string, string, string, time.Time, time.Duration, error) {
	ctx = context.WithValue(ctx, oauth2.HTTPClient, httpClient)
	start := time.Now()

	var idTokenRaw string

	tkn, err := conf.TokenSource(ctx, &oauth2.Token{RefreshToken: oldRefreshToken}).Token()
	if err != nil {
		if strings.Contains(err.Error(), "invalid_grant") {
			return jwt.JSONWebToken{},
				"",
				"",
				"",
				time.Time{},
				time.Duration(0),
				apperrors.ErrRefreshTokenExpired
		}

		return jwt.JSONWebToken{},
			"",
			"",
			"",
			time.Time{},
			time.Duration(0),
			err
	}

	taken := time.Since(start).Seconds()

	metrics.OauthTokensMetric.WithLabelValues("renew").Inc()
	metrics.OauthLatencyMetric.WithLabelValues("renew").Observe(taken)

	token, err := jwt.ParseSigned(tkn.AccessToken, constant.SignatureAlgs[:])
	if err != nil {
		return jwt.JSONWebToken{},
			"",
			"",
			"",
			time.Time{},
			time.Duration(0),
			err
	}

	if enableIDTokenCookie {
		var ok bool

		idTokenRaw, ok = tkn.Extra("id_token").(string)
		if !ok {
			return jwt.JSONWebToken{},
				"",
				"",
				"",
				time.Time{},
				time.Duration(0),
				apperrors.ErrAssertionFailed
		}

		_, err = jwt.ParseSigned(idTokenRaw, constant.SignatureAlgs[:])
		if err != nil {
			return jwt.JSONWebToken{},
				"",
				"",
				"",
				time.Time{},
				time.Duration(0),
				err
		}
	}

	refreshToken, err := jwt.ParseSigned(tkn.RefreshToken, constant.SignatureAlgs[:])
	if err != nil {
		return jwt.JSONWebToken{},
			"",
			"",
			"",
			time.Time{},
			time.Duration(0),
			err
	}

	stdClaims := &jwt.Claims{}

	err = token.UnsafeClaimsWithoutVerification(stdClaims)
	if err != nil {
		return jwt.JSONWebToken{},
			"",
			"",
			"",
			time.Time{},
			time.Duration(0),
			err
	}

	refreshStdClaims := &jwt.Claims{}

	err = refreshToken.UnsafeClaimsWithoutVerification(refreshStdClaims)
	if err != nil {
		return jwt.JSONWebToken{},
			"",
			"",
			"",
			time.Time{},
			time.Duration(0),
			err
	}

	refreshExpiresIn := time.Until(refreshStdClaims.Expiry.Time())

	return *token,
		tkn.AccessToken,
		idTokenRaw,
		tkn.RefreshToken,
		stdClaims.Expiry.Time(),
		refreshExpiresIn,
		nil
}

// CheckClaim checks whether claim in userContext matches claimName, match. It can be String or Strings claim.
func CheckClaim(
	logger *zap.Logger,
	user *models.UserContext,
	claimName string,
	match *regexp.Regexp,
	resourceURL string,
) bool {
	errFields := []zapcore.Field{
		zap.String("claim", claimName),
		zap.String("access", "denied"),
		zap.String("userID", user.ID),
		zap.String("resource", resourceURL),
	}

	lLog := logger.With(errFields...)
	if _, found := user.Claims[claimName]; !found {
		lLog.Warn("the token does not have the claim")
		return false
	}

	switch claims := user.Claims[claimName].(type) {
	case []any:
		for _, v := range claims {
			value, ok := v.(string)
			if !ok {
				lLog.Warn(
					"Problem while asserting claim",
					zap.String(
						"issued",
						fmt.Sprintf("%v", user.Claims[claimName]),
					),
					zap.String("required", match.String()),
				)

				return false
			}

			if match.MatchString(value) {
				return true
			}
		}

		lLog.Warn(
			"claim requirement does not match any element claim group in token",
			zap.String("issued", fmt.Sprintf("%v", user.Claims[claimName])),
			zap.String("required", match.String()),
		)

		return false
	case string:
		if match.MatchString(claims) {
			return true
		}

		lLog.Warn(
			"claim requirement does not match claim in token",
		)

		lLog.Debug(
			"claims",
			zap.String("issued", claims),
			zap.String("required", match.String()),
		)

		return false
	default:
		logger.Error(
			"unable to extract the claim from token not string or array of strings",
		)
	}

	lLog.Warn("unexpected error")

	return false
}

func VerifyOIDCTokens(
	ctx context.Context,
	provider *oidc3.Provider,
	clientID string,
	rawAccessToken string,
	rawIDToken string,
	skipClientIDCheck bool,
	skipIssuerCheck bool,
) (*oidc3.IDToken, *oidc3.IDToken, error) {
	var (
		oAccToken *oidc3.IDToken
		err       error
	)

	oIDToken, idErr := VerifyToken(ctx, provider, rawIDToken, clientID, false, false)

	_, ok := errors.AsType[*oidc3.TokenExpiredError](idErr)
	if idErr != nil && !ok {
		return nil, nil, errors.Join(apperrors.ErrVerifyIDToken, idErr)
	}

	// check https://openid.net/specs/openid-connect-core-1_0.html#ImplicitIDToken - at_hash
	// keycloak seems doesnt support yet at_hash
	// https://stackoverflow.com/questions/60818373/configure-keycloak-to-include-an-at-hash-claim-in-the-id-token
	if oIDToken != nil && oIDToken.AccessTokenHash != "" {
		err = oIDToken.VerifyAccessToken(rawAccessToken)
		if err != nil {
			return nil, nil, errors.Join(apperrors.ErrAccTokenVerifyFailure, err, idErr)
		}
	}

	oAccToken, err = VerifyToken(
		ctx,
		provider,
		rawAccessToken,
		clientID,
		skipClientIDCheck,
		skipIssuerCheck,
	)
	if err != nil {
		return nil, nil, errors.Join(apperrors.ErrAccTokenVerifyFailure, err, idErr)
	}

	return oAccToken, oIDToken, nil
}

func NewOAuth2Config(
	clientID string,
	clientSecret string,
	authURL string,
	tokenURL string,
	scopes []string,
) func(redirectionURL string) *oauth2.Config {
	return func(redirectionURL string) *oauth2.Config {
		defaultScope := []string{"openid"}

		conf := &oauth2.Config{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			Endpoint: oauth2.Endpoint{
				AuthURL:  authURL,
				TokenURL: tokenURL,
			},
			RedirectURL: redirectionURL,
			Scopes:      append(scopes, defaultScope...),
		}

		return conf
	}
}

type LimitedBufferPool struct {
	pool  *sync.Pool
	limit int32
	count int32
}

func NewLimitedBufferPool(limit int32) *LimitedBufferPool {
	return &LimitedBufferPool{
		pool: &sync.Pool{
			New: func() any {
				return &bytes.Buffer{}
			},
		},
		limit: limit,
		count: 0,
	}
}

func (limPool *LimitedBufferPool) Get() (*bytes.Buffer, error) {
	curr := atomic.LoadInt32(&limPool.count)
	if curr > 0 {
		atomic.AddInt32(&limPool.count, int32(-1))
	}

	val, ok := limPool.pool.Get().(*bytes.Buffer)
	if !ok {
		return nil, errors.New("assertion to *bytes.Buffer failed")
	}

	return val, nil
}

func (limPool *LimitedBufferPool) Put(buf *bytes.Buffer) {
	curr := atomic.LoadInt32(&limPool.count)
	if curr <= limPool.limit {
		atomic.AddInt32(&limPool.count, int32(1))

		buf.Reset()
		limPool.pool.Put(buf)
	}
}

func (limPool *LimitedBufferPool) Capacity() int32 {
	return atomic.LoadInt32(&limPool.count)
}

func CheckMaxSize(reader io.Reader, maxSize int) error {
	startSize := 512
	buf := make([]byte, 0, startSize)
	finalSize := 0
	nextGrowBy := 256
	expFactor := 2

	for {
		n, err := reader.Read(buf[0:cap(buf)])
		finalSize += n

		if err != nil {
			if !errors.Is(err, io.EOF) {
				return err
			}

			if finalSize >= maxSize {
				return apperrors.ErrContentSize
			}

			return nil
		}

		if finalSize >= maxSize {
			return apperrors.ErrContentSize
		}

		if cap(buf)-len(buf) < cap(buf)/16 {
			buf = append([]byte(nil), make([]byte, nextGrowBy)...)[:0]
			nextGrowBy += nextGrowBy / expFactor
		}
	}
}

type RandomCorpus []rune

func LetterCorpus() RandomCorpus {
	return []rune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
}

func DotPathCorpus() RandomCorpus {
	return []rune("aBcD/.")
}

func UnescapePathCorpus() RandomCorpus {
	return []rune(`aBcDf52%\/.`)
}

func GetRandomString(n int, corpus RandomCorpus) (string, error) {
	runes := make([]rune, n)
	for idx := range runes {
		num, err := rand.Int(rand.Reader, big.NewInt(int64(len(corpus))))
		if err != nil {
			return "", err
		}

		runes[idx] = corpus[num.Int64()]
	}

	return string(runes), nil
}

func ReadFile(fileRoot, filename string) ([]byte, error) {
	var (
		err     error
		content []byte
	)

	if fileRoot != "" {
		root, err := os.OpenRoot(fileRoot)
		if err != nil {
			return nil, err
		}

		defer root.Close()

		content, err = root.ReadFile(filename)
		if err != nil {
			return nil, err
		}
	} else {
		content, err = os.ReadFile(filename)
		if err != nil {
			return nil, err
		}
	}

	return content, nil
}

func LoadX509KeyPairFromRoot(fileRoot, certFile, keyFile string) (tls.Certificate, error) {
	certPEMBlock, err := ReadFile(fileRoot, certFile)
	if err != nil {
		return tls.Certificate{}, err
	}

	keyPEMBlock, err := ReadFile(fileRoot, keyFile)
	if err != nil {
		return tls.Certificate{}, err
	}

	return tls.X509KeyPair(certPEMBlock, keyPEMBlock)
}

type UnescapeMode int

const (
	SlashOmit   UnescapeMode = iota
	SlashOnly   UnescapeMode = iota
	PercentOnly UnescapeMode = iota
	UnescapeAll UnescapeMode = iota
)

//nolint:cyclop
func UnescapePath(path string, mode UnescapeMode) (string, error) {
	// Count %, check that they're well-formed.
	escapeCount := 0
	escapeSeqLen := 3
	slashCount := 0

	for idx := 0; idx < len(path); {
		switch path[idx] {
		case '%':
			invalidHex := idx+2 >= len(path) || !ishex(path[idx+1]) || !ishex(path[idx+2])
			if invalidHex {
				if mode == PercentOnly {
					path = path[idx:]
					if len(path) > escapeSeqLen {
						path = path[:escapeSeqLen]
					}

					return "", UnescapeError(path)
				}

				idx++

				continue
			}

			escapeCount++

			if mode == SlashOmit {
				isSlash := path[idx+1] == '2' && (path[idx+2] == 'F' || path[idx+2] == 'f')
				isBackSlash := path[idx+1] == '5' && (path[idx+2] == 'C' || path[idx+2] == 'c')

				if isSlash || isBackSlash {
					slashCount++
				}
			}

			idx += escapeSeqLen
		case '+':
			idx++
		default:
			idx++
		}
	}

	earlySlashExit := (mode == SlashOmit && escapeCount == slashCount)
	if escapeCount == 0 || earlySlashExit {
		return path, nil
	}

	var unescapedPlusSign byte = '+'

	out := make([]byte, 0, len(path))

	for idx := 0; idx < len(path); idx++ {
		switch path[idx] {
		case '%':
			invalidHex := idx+2 >= len(path) || !ishex(path[idx+1]) || !ishex(path[idx+2])
			if invalidHex {
				out = append(out, path[idx])
				continue
			}

			hexSeq := []byte(path[idx : idx+3])
			isSlash := path[idx+1] == '2' && (path[idx+2] == 'F' || path[idx+2] == 'f')
			isBackSlash := path[idx+1] == '5' && (path[idx+2] == 'C' || path[idx+2] == 'c')
			isPercent := path[idx+1] == '2' && path[idx+2] == '5'

			switch mode {
			case SlashOmit:
				if isSlash || isBackSlash {
					out = append(out, hexSeq...)
				} else {
					out = append(out, unhex(path[idx+1])<<4|unhex(path[idx+2]))
				}

				idx += 2
			case SlashOnly:
				switch {
				case isSlash:
					out = append(out, '/')
				case isBackSlash:
					out = append(out, '\\')
				default:
					out = append(out, hexSeq...)
				}

				idx += 2
			case PercentOnly:
				if isPercent {
					limit := 100
					numChars := 2
					next := idx + 1

					for repeat := range limit {
						next += numChars

						if repeat == limit-1 {
							return "", UnescapeError("too many hidden percent hex encodings, path: " + path)
						}

						repeatedPercent := false

						if len(path)-1 >= next+1 {
							n := path[next]
							n1 := path[next+1]

							repeatedPercent = n == '2' && n1 == '5'
							if repeatedPercent {
								numChars = 2
								continue
							}
						}

						if !repeatedPercent && len(path)-1 >= next+2 {
							n := path[next]
							n1 := path[next+1]
							n2 := path[next+2]

							repeatedPercent = n == '%' && n1 == '2' && n2 == '5'
							if repeatedPercent {
								numChars = 3
								continue
							}
						}

						out = append(out, '%')
						idx = next - 1

						break
					}
				} else {
					out = append(out, hexSeq...)
					idx += 2
				}
			case UnescapeAll:
				out = append(out, unhex(path[idx+1])<<4|unhex(path[idx+2]))
				idx += 2
			}
		case '+':
			out = append(out, unescapedPlusSign)
		default:
			out = append(out, path[idx])
		}
	}

	return string(out), nil
}

func ishex(c byte) bool {
	return hexCharsTable[c]
}

// Precondition: ishex(c) is true.
//
//nolint:mnd
func unhex(c byte) byte {
	return 9*(c>>6) + (c & 15)
}

func RemovePathDotSegments(path string) string {
	if len(path) > 0 {
		var (
			dotFree   []string
			lastIsDot bool
		)

		const (
			dot    = "."
			twoDot = ".."
		)

		for section := range strings.SplitSeq(path, "/") {
			if section == twoDot {
				if len(dotFree) > 0 {
					dotFree = dotFree[:len(dotFree)-1]
				}
			} else if section != "." {
				dotFree = append(dotFree, section)
			}

			lastIsDot = (section == dot || section == twoDot)
		}

		path = strings.Join(dotFree, "/")
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}

		// Special case if the last segment was a dot, make sure the path ends with a slash
		if lastIsDot && !strings.HasSuffix(path, "/") {
			path += "/"
		}
	}

	return path
}

//nolint:cyclop
func NormalizePath(
	pathEscapedSlashes bool,
	mergeSlashes bool,
	normalizePath bool,
	normalizationPathParams bool,
	stripPathParams bool,
	path string,
) (string, error) {
	var err error

	if stripPathParams {
		path = RemovePathParams(path)
	}

	if len(path) > 0 {
		if normalizePath {
			path, err = UnescapePath(path, PercentOnly)
			if err != nil {
				return "", err
			}
		}

		if !pathEscapedSlashes {
			if normalizationPathParams {
				segments := strings.Split(path, "/")
				for idx, seg := range segments {
					before, after, found := strings.Cut(seg, ";")

					beforeUnescaped, err := UnescapePath(before, SlashOnly)
					if err != nil {
						return "", err
					}

					if found {
						segments[idx] = beforeUnescaped + ";" + after
					} else {
						segments[idx] = before
					}
				}

				path = strings.Join(segments, "/")
			} else {
				path, err = UnescapePath(path, SlashOnly)
				if err != nil {
					return "", err
				}
			}
		}

		if normalizationPathParams {
			path = RemoveOrphanedPathParams(path)
		}

		if mergeSlashes {
			path = ReplaceDuplicateByte(path, '/')
		}

		if normalizePath {
			path, err = UnescapePath(path, SlashOmit)
			if err != nil {
				return "", err
			}

			if stripPathParams {
				path = RemovePathParams(path)
			}

			if normalizationPathParams {
				path = RemoveOrphanedPathParams(path)
			}

			path = RemovePathDotSegments(path)
		}
	}

	return path, nil
}

func ReplaceDuplicateByte(path string, replacedChar byte) string {
	out := make([]byte, 0, len(path))

	tmp := 0

	for idx := range len(path) {
		switch path[idx] {
		case replacedChar:
			tmp++
			continue
		default:
			if tmp > 0 {
				out = append(out, replacedChar)

				tmp = 0
			}

			out = append(out, path[idx])
		}
	}

	if tmp > 0 {
		out = append(out, replacedChar)
	}

	return string(out)
}

func RemovePathParams(path string) string {
	if path == "" {
		return path
	}

	segments := strings.Split(path, "/")

	for i, segment := range segments {
		before, _, _ := strings.Cut(segment, ";")
		segments[i] = before
	}

	return strings.Join(segments, "/")
}

func RemoveOrphanedPathParams(path string) string {
	if path == "" {
		return path
	}

	segments := strings.Split(path, "/")
	for idx, seg := range segments {
		if len(seg) > 0 {
			switch {
			case seg[0] == ';':
				segments[idx] = ""
			case len(seg) > 1 && seg[0:2] == ".;":
				segments[idx] = "."
			case len(seg) > 2 && seg[0:3] == "..;":
				segments[idx] = ".."
			}
		}
	}

	path = strings.Join(segments, "/")

	return path
}
