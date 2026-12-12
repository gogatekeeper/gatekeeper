package middleware

import (
	"context"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/elazarl/goproxy"
	"github.com/go-chi/chi/v5/middleware"
	uuid "github.com/gofrs/uuid"
	"github.com/gogatekeeper/gatekeeper/pkg/apperrors"
	"github.com/gogatekeeper/gatekeeper/pkg/constant"
	"github.com/gogatekeeper/gatekeeper/pkg/proxy/cookie"
	"github.com/gogatekeeper/gatekeeper/pkg/proxy/core"
	"github.com/gogatekeeper/gatekeeper/pkg/proxy/metrics"
	"github.com/gogatekeeper/gatekeeper/pkg/proxy/models"
	"github.com/gogatekeeper/gatekeeper/pkg/utils"
	"go.uber.org/zap"
)

//nolint:cyclop
func EntrypointMiddleware(
	logger *zap.Logger,
	normalizePath bool,
	normalizePathUpstream bool,
	mergeSlashes bool,
	mergeSlashesUpstream bool,
	pathEscapedSlashes bool,
	pathEscapedSlashesUpstream bool,
	allowEscapedSlashesPath bool,
	normalizationPathParams bool,
	stripPathParams bool,
	normalizationPathParamsUpstream bool,
	stripPathParamsUpstream bool,
	accessForbidden func(wrt http.ResponseWriter, req *http.Request) context.Context,
) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		internalEqUpstream := false
		isMergeSame := mergeSlashes == mergeSlashesUpstream
		isNormalizeSame := normalizePath == normalizePathUpstream
		isPathEscapeSame := pathEscapedSlashes == pathEscapedSlashesUpstream
		isNormalizationPathParamsSame := normalizationPathParams == normalizationPathParamsUpstream
		isStripPathParamsSame := stripPathParams == stripPathParamsUpstream

		if isMergeSame && isNormalizeSame && isPathEscapeSame &&
			isNormalizationPathParamsSame && isStripPathParamsSame {
			internalEqUpstream = true
		}

		return http.HandlerFunc(func(wrt http.ResponseWriter, req *http.Request) {
			// @step: create a context for the request
			scope := &models.RequestScope{}

			// Save the exact formatting of the incoming request so we can use it later
			originalPath := req.URL.Path
			originalRawPath := req.URL.RawPath
			originalOpaque := req.URL.Opaque
			normalizedPath := req.URL.RawPath
			normalizedPathUpstream := req.URL.RawPath

			if !allowEscapedSlashesPath {
				hasLowerBackSlash := strings.Contains(req.URL.RawPath, constant.LowerBackSlash)
				hasUpperBackSlash := strings.Contains(req.URL.RawPath, constant.UpperBackSlash)
				hasLowerSlash := strings.Contains(req.URL.RawPath, constant.LowerSlash)
				hasUpperSlash := strings.Contains(req.URL.RawPath, constant.UpperSlash)

				if hasLowerBackSlash || hasUpperBackSlash || hasLowerSlash || hasUpperSlash {
					accessForbidden(wrt, req)
					return
				}
			}

			if req.URL.RawPath == "" {
				normalizedPathUpstream = req.URL.Path
				normalizedPath = req.URL.Path
			}

			scope.Logger = logger

			logger.Debug("Original, received path", zap.String("path", originalPath))
			logger.Debug("OriginalRawPath, received raw path", zap.String("path", originalRawPath))

			normalizedPath, err := utils.NormalizePath(
				pathEscapedSlashes,
				mergeSlashes,
				normalizePath,
				normalizationPathParams,
				stripPathParams,
				normalizedPath,
			)
			if err != nil {
				logger.Error(
					"failed normalizing path",
					zap.String("path", normalizedPath),
					zap.Error(err),
				)

				accessForbidden(wrt, req)
				return //nolint:wsl_v5
			}

			if internalEqUpstream {
				normalizedPathUpstream = normalizedPath
			} else {
				normalizedPathUpstream, err = utils.NormalizePath(
					pathEscapedSlashesUpstream,
					mergeSlashesUpstream,
					normalizePathUpstream,
					normalizationPathParamsUpstream,
					stripPathParamsUpstream,
					normalizedPathUpstream,
				)
				if err != nil {
					logger.Error(
						"failed normalizing upstream path",
						zap.String("path", normalizedPathUpstream),
						zap.Error(err),
					)

					accessForbidden(wrt, req)
					return //nolint:wsl_v5
				}
			}

			if !strings.HasPrefix(normalizedPath, "/") {
				normalizedPath = "/" + normalizedPath
			}

			if !strings.HasPrefix(normalizedPathUpstream, "/") {
				normalizedPathUpstream = "/" + normalizedPathUpstream
			}

			unescapedPath, err := utils.UnescapePath(normalizedPathUpstream, utils.UnescapeAll)
			if err != nil {
				logger.Error(
					"failed unescaping normalized upstream path",
					zap.String("path", normalizedPathUpstream),
					zap.Error(err),
				)

				accessForbidden(wrt, req)
				return //nolint:wsl_v5
			}

			scope.RawPath = normalizedPathUpstream
			scope.Path = unescapedPath

			logger.Debug("Upstream, normalized path", zap.String("path", scope.RawPath))

			req.URL.RawPath = normalizedPath
			req.URL.Path = normalizedPath

			logger.Debug("Internal, normalized path", zap.String("path", req.URL.Path))
			logger.Debug("Internal, normalized raw path", zap.String("path", req.URL.RawPath))

			resp := middleware.NewWrapResponseWriter(wrt, 1)
			start := time.Now()
			// All the processing, including forwarding the request upstream and getting the response,
			// happens here in this chain.
			next.ServeHTTP(resp, req.WithContext(context.WithValue(req.Context(), constant.ContextScopeName, scope)))

			// @metric record the time taken then response code
			metrics.LatencyMetric.Observe(time.Since(start).Seconds())
			metrics.StatusMetric.WithLabelValues(strconv.Itoa(resp.Status()), req.Method).Inc()

			// place back the original uri for any later consumers
			req.URL.Path = originalPath
			req.URL.RawPath = originalRawPath
			req.URL.Opaque = originalOpaque
		})
	}
}

// RequestIDMiddleware is responsible for adding a request id if none found.
func RequestIDMiddleware(header string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(wrt http.ResponseWriter, req *http.Request) {
			if v := req.Header.Get(header); v == "" {
				uuid, err := uuid.NewV1()
				if err != nil {
					wrt.WriteHeader(http.StatusInternalServerError)
				}

				req.Header.Set(header, uuid.String())
			}

			next.ServeHTTP(wrt, req)
		})
	}
}

// LoggingMiddleware is a custom http logger.
func LoggingMiddleware(
	logger *zap.Logger,
	verbose bool,
) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			start := time.Now()

			resp, assertOk := w.(middleware.WrapResponseWriter)
			if !assertOk {
				logger.Error(apperrors.ErrAssertionFailed.Error())
				return
			}

			scope, assertOk := req.Context().Value(constant.ContextScopeName).(*models.RequestScope)
			if !assertOk {
				logger.Error(apperrors.ErrAssertionFailed.Error())
				return
			}

			addr := utils.RealIP(req)
			if verbose {
				requestLogger := logger.With(
					zap.Any("headers", req.Header),
					zap.String("normalized path", req.URL.Path),
					zap.String("method", req.Method),
					zap.String("client_ip", addr),
				)
				scope.Logger = requestLogger
			}

			next.ServeHTTP(resp, req)

			if req.URL.Path == req.URL.RawPath || req.URL.RawPath == "" {
				scope.Logger.Info("client request",
					zap.Duration("latency", time.Since(start)),
					zap.Int("status", resp.Status()),
					zap.Int("bytes", resp.BytesWritten()),
					zap.String("remote_addr", req.RemoteAddr),
					zap.String("method", req.Method),
					zap.String("normalized path", req.URL.Path))
			} else {
				scope.Logger.Info("client request",
					zap.Duration("latency", time.Since(start)),
					zap.Int("status", resp.Status()),
					zap.Int("bytes", resp.BytesWritten()),
					zap.String("remote_addr", req.RemoteAddr),
					zap.String("method", req.Method),
					zap.String("normalized path", req.URL.Path),
					zap.String("normalized raw path", req.URL.RawPath))
			}
		})
	}
}

// ResponseHeaderMiddleware is responsible for adding response headers.
func ResponseHeaderMiddleware(headers map[string]string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(wrt http.ResponseWriter, req *http.Request) {
			// @step: inject any custom response headers
			for k, v := range headers {
				wrt.Header().Set(k, v)
			}

			next.ServeHTTP(wrt, req)
		})
	}
}

func DenyMiddleware(
	logger *zap.Logger,
	accessForbidden func(wrt http.ResponseWriter, req *http.Request) context.Context,
) func(http.Handler) http.Handler {
	return func(_ http.Handler) http.Handler {
		logger.Debug("enabling the deny middleware")

		return http.HandlerFunc(func(wrt http.ResponseWriter, req *http.Request) {
			accessForbidden(wrt, req)
		})
	}
}

// ProxyDenyMiddleware just block everything.
func ProxyDenyMiddleware(logger *zap.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(wrt http.ResponseWriter, req *http.Request) {
			ctxVal := req.Context().Value(constant.ContextScopeName)

			var scope *models.RequestScope
			if ctxVal == nil {
				scope = &models.RequestScope{}
			} else {
				var assertOk bool

				scope, assertOk = ctxVal.(*models.RequestScope)
				if !assertOk {
					logger.Error(apperrors.ErrAssertionFailed.Error())
					return
				}
			}

			scope.NoProxy = true
			// update the request context
			ctx := context.WithValue(req.Context(), constant.ContextScopeName, scope)

			next.ServeHTTP(wrt, req.WithContext(ctx))
		})
	}
}

func MethodCheckMiddleware(logger *zap.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		logger.Info("enabling method check middleware")

		return http.HandlerFunc(func(wrt http.ResponseWriter, req *http.Request) {
			if !utils.IsValidHTTPMethod(req.Method) {
				logger.Warn("method not implemented ", zap.String("method", req.Method))
				wrt.WriteHeader(http.StatusNotImplemented)

				return
			}

			next.ServeHTTP(wrt, req)
		})
	}
}

func ForwardedMethodCheckMiddleware(logger *zap.Logger, oAuthURI string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		logger.Info("enabling forwarded method check middleware")

		return http.HandlerFunc(func(wrt http.ResponseWriter, req *http.Request) {
			if !strings.Contains(req.URL.Path, oAuthURI) {
				forwardedMethod := req.Header.Get(constant.HeaderXForwardedMethod)
				if !utils.IsValidHTTPMethod(forwardedMethod) {
					logger.Warn("method not implemented ", zap.String("forwarded_method", forwardedMethod))
					wrt.WriteHeader(http.StatusNotImplemented)

					return
				}
			}

			next.ServeHTTP(wrt, req)
		})
	}
}

// IdentityHeadersMiddleware is responsible for adding the authentication headers to upstream
//
//nolint:cyclop
func IdentityHeadersMiddleware(
	logger *zap.Logger,
	custom []string,
	excludeClaims []string,
	cookieAccessName string,
	cookieRefreshName string,
	noProxy bool,
	enableTokenHeader bool,
	enableAuthzHeader bool,
	enableAuthzCookies bool,
	enableHeaderEncoding bool,
	enableIDTokenClaims bool,
	enableUserInfoClaims bool,
) func(http.Handler) http.Handler {
	customClaims := make(map[string]string)

	const minSliceLength int = 1

	cookieFilter := []string{cookieAccessName, cookieRefreshName}

	for _, val := range custom {
		xslices := strings.Split(val, "|")

		val = xslices[0]
		if len(xslices) > minSliceLength {
			customClaims[val] = utils.ToHeader(xslices[1])
		} else {
			customClaims[val] = utils.ToXHeader(val)
		}
	}

	baseHeaderSet := getFilteredBaseIdentityHeaderSet(excludeClaims)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(wrt http.ResponseWriter, req *http.Request) {
			scope, assertOk := req.Context().Value(constant.ContextScopeName).(*models.RequestScope)
			if !assertOk {
				logger.Error(apperrors.ErrAssertionFailed.Error())
				return
			}

			var headers http.Header
			if noProxy {
				headers = wrt.Header()
			} else {
				headers = req.Header
			}

			if scope.Identity != nil {
				user := scope.Identity

				for headerName, headerValFunc := range baseHeaderSet {
					if enableHeaderEncoding {
						headers.Set(
							headerName,
							mime.BEncoding.Encode(
								constant.IdentityHeaderEncoding,
								headerValFunc(user),
							),
						)
					} else {
						headers.Set(headerName, headerValFunc(user))
					}
				}

				// should we add the token header?
				if enableTokenHeader {
					headers.Set(constant.TokenHeader, user.RawToken)
				}
				// add the authorization header if requested
				if enableAuthzHeader {
					headers.Set(constant.AuthorizationHeader, "Bearer "+user.RawToken)
				}
				// are we filtering out the cookies
				if !enableAuthzCookies {
					_ = cookie.FilterCookies(req, cookieFilter)
				}
				// inject any custom claims
				for claim, header := range customClaims {
					if claim, found := user.Claims[claim]; found {
						val := fmt.Sprintf("%v", claim)
						if enableHeaderEncoding {
							val = mime.BEncoding.Encode(constant.IdentityHeaderEncoding, val)
						}

						headers.Set(header, val)
					}

					if enableIDTokenClaims {
						if claim, found := user.IDTokenClaims[claim]; found {
							val := fmt.Sprintf("%v", claim)
							if enableHeaderEncoding {
								val = mime.BEncoding.Encode(constant.IdentityHeaderEncoding, val)
							}

							headers.Set(header, val)
						}
					}

					if enableUserInfoClaims {
						if claim, found := user.UserInfoClaims[claim]; found {
							val := fmt.Sprintf("%v", claim)
							if enableHeaderEncoding {
								val = mime.BEncoding.Encode(constant.IdentityHeaderEncoding, val)
							}

							headers.Set(header, val)
						}
					}
				}
			}

			next.ServeHTTP(wrt, req)
		})
	}
}

// ProxyMiddleware is responsible for handles reverse proxy
// request to the upstream endpoint
//
//nolint:cyclop
func ProxyMiddleware(
	logger *zap.Logger,
	corsOrigins []string,
	headers map[string]string,
	endpoint *url.URL,
	preserveHost bool,
	enableSigningHmac bool,
	encryptionKey string,
	upstream core.ReverseProxy,
) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(wrt http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(wrt, req)

			// @step: retrieve the request scope
			ctxVal := req.Context().Value(constant.ContextScopeName)

			var scope *models.RequestScope

			if ctxVal != nil {
				var assertOk bool

				scope, assertOk = ctxVal.(*models.RequestScope)
				if !assertOk {
					logger.Error(apperrors.ErrAssertionFailed.Error())
					return
				}

				if scope.AccessDenied || scope.NoProxy {
					return
				}
			}

			// @step: add the proxy forwarding headers
			req.Header.Set(constant.HeaderXRealIP, utils.RealIP(req))

			if xff := req.Header.Get(constant.HeaderXForwardedFor); xff == "" {
				req.Header.Set(constant.HeaderXForwardedFor, utils.RealIP(req))
			}

			if xfh := req.Header.Get(constant.HeaderXForwardedHost); xfh == "" {
				req.Header.Set(constant.HeaderXForwardedHost, req.Host)
			}

			if len(corsOrigins) > 0 {
				// if CORS is enabled by Gatekeeper, do not propagate CORS requests upstream
				req.Header.Del("Origin")
			}
			// @step: add any custom headers to the request
			for k, v := range headers {
				req.Header.Set(k, v)
			}

			// @note: by default goproxy only provides a forwarding proxy,
			// thus all requests have to be absolute and we must update the host headers
			req.URL.Host = endpoint.Host
			req.URL.Scheme = endpoint.Scheme
			// Restore the unprocessed original path, so that we pass upstream exactly what we received
			// as the resource request.
			if scope != nil {
				req.URL.Path = scope.Path
				req.URL.RawPath = scope.RawPath
			}

			if v := req.Header.Get("Host"); v != "" {
				req.Host = v
				req.Header.Del("Host")
			} else if !preserveHost {
				req.Host = endpoint.Host
			}

			if utils.IsUpgradedConnection(req) {
				clientIP := utils.RealIP(req)
				logger.Debug(
					"upgrading the connnection",
					zap.String("client_ip", clientIP),
					zap.String("remote_addr", req.RemoteAddr),
				)

				upstreamProxy, assertOk := upstream.(*goproxy.ProxyHttpServer)
				if !assertOk {
					logger.Error(
						apperrors.ErrAssertionFailed.Error(),
						zap.String("assert", "goproxy"),
					)
					wrt.WriteHeader(http.StatusInternalServerError)

					return
				}

				tlsConfig := upstreamProxy.Tr.TLSClientConfig

				err := utils.TryUpdateConnection(logger, req, wrt, endpoint, tlsConfig)
				if err != nil {
					logger.Error("failed to upgrade connection", zap.Error(err))

					if !errors.Is(err, apperrors.ErrConnectionUpgrade) {
						wrt.WriteHeader(http.StatusInternalServerError)
					}

					return
				}

				return
			}

			if enableSigningHmac {
				reqHmac, err := utils.GenerateHmac(req, encryptionKey)
				if err != nil {
					logger.Error(err.Error())
				}

				req.Header.Set(constant.HeaderXHMAC, reqHmac)
			}

			upstream.ServeHTTP(wrt, req)
		})
	}
}

func ForwardAuthMiddleware(logger *zap.Logger, oAuthURI string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		logger.Info("enabling the forward-auth middleware")

		return http.HandlerFunc(func(wrt http.ResponseWriter, req *http.Request) {
			if !strings.Contains(req.URL.Path, oAuthURI) {
				if forwardedPath := req.Header.Get(constant.HeaderXForwardedURI); forwardedPath != "" {
					req.URL.Path = forwardedPath
					req.URL.RawPath = forwardedPath
				}

				if forwardedMethod := req.Header.Get(constant.HeaderXForwardedMethod); forwardedMethod != "" {
					req.Method = forwardedMethod
				}
			}

			next.ServeHTTP(wrt, req)
		})
	}
}

func getFilteredBaseIdentityHeaderSet(excludeClaims []string) map[string]func(user *models.UserContext) string {
	headerSet := constant.GetBaseIdentityHeaderSet()

	if len(excludeClaims) > 0 {
		for _, excludedClaim := range excludeClaims {
			delete(headerSet, utils.ToXHeader(excludedClaim))
		}
	}

	return headerSet
}

//nolint:cyclop
func MaxBodySizeMiddleware(
	logger *zap.Logger,
	maxBodySize int,
) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		logger.Info("enabling max body size middleware")

		bodyMethods := []string{http.MethodPost}

		return http.HandlerFunc(func(wrt http.ResponseWriter, req *http.Request) {
			contentLength := req.Header.Get("Content-Length")
			transferEncoding := req.Header.Get("Transfer-Encoding")

			if contentLength == "" && transferEncoding == "" && slices.Contains(bodyMethods, req.Method) {
				logger.Error(apperrors.ErrEmptyContentLengthAndTransferer.Error())
				wrt.WriteHeader(http.StatusBadRequest)

				return
			}

			if contentLength != "" && transferEncoding != "" {
				logger.Error(
					apperrors.ErrBothContentLengthAndTransfer.Error(),
					zap.String("content-length", contentLength),
					zap.String("transfer-encoding", transferEncoding),
				)

				wrt.WriteHeader(http.StatusBadRequest)

				return
			}

			if contentLength != "" {
				contentSize, err := strconv.ParseUint(contentLength, 10, 32)
				if err != nil {
					err = errors.Join(apperrors.ErrParseContentLength, err)

					logger.Error(
						err.Error(),
						zap.String("length", contentLength),
					)

					wrt.WriteHeader(http.StatusInternalServerError)

					return
				}

				if int(contentSize) >= maxBodySize {
					logger.Warn("request body too large")
					wrt.WriteHeader(http.StatusRequestEntityTooLarge)

					return
				}
			}

			err := utils.CheckMaxSize(req.Body, maxBodySize)
			if err != nil {
				req.Body.Close()

				if errors.Is(err, apperrors.ErrContentSize) {
					logger.Warn("request body too large")
					wrt.WriteHeader(http.StatusRequestEntityTooLarge)
				}

				logger.Error(err.Error())
				wrt.WriteHeader(http.StatusInternalServerError)

				return
			}

			next.ServeHTTP(wrt, req)
		})
	}
}

func MaxHeadersMiddleware(
	logger *zap.Logger,
	maxHeaders int,
) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		logger.Info("enabling max headers middleware")

		return http.HandlerFunc(func(wrt http.ResponseWriter, req *http.Request) {
			if len(req.Header) > maxHeaders {
				logger.Warn("maxHeaders reached, too many headers")
				wrt.WriteHeader(http.StatusForbidden)

				return
			}

			next.ServeHTTP(wrt, req)
		})
	}
}
