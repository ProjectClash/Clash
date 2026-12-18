package route

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/ProjectClash/Clash/adapter"
	"github.com/ProjectClash/Clash/adapter/outboundgroup"
	"github.com/ProjectClash/Clash/common/utils"
	"github.com/ProjectClash/Clash/component/profile/cachefile"
	C "github.com/ProjectClash/Clash/constant"
	"github.com/ProjectClash/Clash/tunnel"

	"github.com/metacubex/chi"
	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
)

var (
	SwitchProxiesCallback func(sGroup string, sProxy string)
)

func proxyRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/", getProxies)

	r.Route("/{name}", func(r chi.Router) {
		r.Use(parseProxyName, findProxyByName)
		r.Get("/", getProxy)
		r.Get("/delay", getProxyDelay)
		r.Put("/", updateProxy)
		r.Delete("/", unfixedProxy)
	})
	return r
}

func parseProxyName(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := getEscapeParam(r, "name")
		ctx := context.WithValue(r.Context(), CtxKeyProxyName, name)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func findProxyByName(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.Context().Value(CtxKeyProxyName).(string)
		proxy, exist := tunnel.LookupProxy(name)
		if !exist {
			render.Status(r, http.StatusNotFound)
			render.JSON(w, r, ErrNotFound)
			return
		}

		ctx := context.WithValue(r.Context(), CtxKeyProxy, proxy)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func getProxies(w http.ResponseWriter, r *http.Request) {
	proxies := tunnel.Proxies()
	if library := tunnel.ProxyLibrary(); library != nil {
		clashStreamProxies(w, r, proxies, library)
		return
	}
	if clashWriteProxies(w, r, proxies) {
		return
	}
	render.JSON(w, r, render.M{
		"proxies": proxies,
	})
}

func getProxy(w http.ResponseWriter, r *http.Request) {
	proxy := r.Context().Value(CtxKeyProxy).(C.Proxy)
	render.JSON(w, r, proxy)
}

func updateProxy(w http.ResponseWriter, r *http.Request) {
	req := struct {
		Name string `json:"name"`
	}{}
	if err := render.DecodeJSON(r.Body, &req); err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}

	proxy := r.Context().Value(CtxKeyProxy).(C.Proxy)
	selector, ok := proxy.Adapter().(outboundgroup.SelectAble)
	if !ok {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError("Must be a Selector"))
		return
	}

	err := cachefile.SelectIn(nil, proxy.Name(), req.Name, cachefile.GroupLive(groupStillRuns(proxy)), func() (func(context.Context), error) {
		return outboundgroup.SetDeferringMeasurement(selector, req.Name)
	})
	if errors.Is(err, cachefile.ErrGroupReplaced) {
		render.Status(r, http.StatusConflict)
		render.JSON(w, r, newError("Selector update error: the configuration changed; select again"))
		return
	}
	if err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError(fmt.Sprintf("Selector update error: %s", err.Error())))
		return
	}

	if SwitchProxiesCallback != nil {
		// refresh tray menu
		go SwitchProxiesCallback(proxy.Name(), req.Name)
	}
	render.NoContent(w, r)
}

func getProxyDelay(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	url := query.Get("url")
	timeout, err := strconv.ParseInt(query.Get("timeout"), 10, 16)
	if err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}

	expectedStatus, err := utils.NewUnsignedRanges[uint16](query.Get("expected"))
	if err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}

	proxy := r.Context().Value(CtxKeyProxy).(C.Proxy)

	ctx, cancel := context.WithTimeout(r.Context(), time.Millisecond*time.Duration(timeout))
	defer cancel()

	var delay uint16
	satisfied, status := true, 0
	if outcomes, ok := proxy.(adapter.URLTestOutcomeProvider); ok {
		var outcome adapter.URLTestOutcome
		outcome, err = outcomes.URLTestOutcome(ctx, url, expectedStatus)
		delay, satisfied, status = outcome.Delay, outcome.Satisfied, outcome.HTTPStatus
	} else {
		delay, err = proxy.URLTest(ctx, url, expectedStatus)
	}
	if ctx.Err() != nil && !errors.Is(err, adapter.ErrURLTestDeferred) {
		render.Status(r, http.StatusGatewayTimeout)
		render.JSON(w, r, ErrRequestTimeout)
		return
	}

	if err != nil || delay == 0 || !satisfied {
		render.Status(r, http.StatusServiceUnavailable)
		sentence := "An error occurred in the delay test"
		switch {
		case err != nil:
			sentence = err.Error()
		case !satisfied:
			sentence = fmt.Sprintf("unexpected HTTP status %d from URL test target", status)
		}
		answer := render.M{"message": sentence, "httpStatus": status}
		if errors.Is(err, adapter.ErrURLTestDeferred) {
			answer["deferred"] = true
		} else if failure := adapter.ClassifyURLTestFailure(err, satisfied, status); failure != nil {
			answer["failure"] = render.M{
				"kind":    failure.Kind,
				"errno":   failure.Errno,
				"message": failure.Message,
			}
		}
		render.JSON(w, r, answer)
		return
	}

	render.JSON(w, r, render.M{
		"delay": delay,
	})
}

func unfixedProxy(w http.ResponseWriter, r *http.Request) {
	proxy := r.Context().Value(CtxKeyProxy).(C.Proxy)
	if selectAble, ok := proxy.Adapter().(outboundgroup.SelectAble); ok && proxy.Type() != C.Selector {
		if errors.Is(cachefile.Cache().Select(proxy.Name(), "", groupStillRuns(proxy), func() error { selectAble.ForceSet(""); return nil }), cachefile.ErrGroupReplaced) {
			render.Status(r, http.StatusConflict)
			render.JSON(w, r, newError("the configuration changed; try again"))
			return
		}
		render.NoContent(w, r)
		return
	}
	render.Status(r, http.StatusBadRequest)
	render.JSON(w, r, ErrBadRequest)
}
