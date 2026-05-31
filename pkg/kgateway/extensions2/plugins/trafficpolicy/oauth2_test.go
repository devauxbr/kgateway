package trafficpolicy

import (
	"fmt"
	"testing"

	envoyroutev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	envoyoauth2v3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/oauth2/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"istio.io/istio/pkg/kube/krt"
	"istio.io/istio/pkg/kube/krt/krttest"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	gwv1b1 "sigs.k8s.io/gateway-api/apis/v1beta1"

	kgwv1a1 "github.com/kgateway-dev/kgateway/v2/api/v1alpha1/kgateway"
	"github.com/kgateway-dev/kgateway/v2/pkg/kgateway/wellknown"
	"github.com/kgateway-dev/kgateway/v2/pkg/krtcollections"
	"github.com/kgateway-dev/kgateway/v2/pkg/pluginsdk/filters"
	"github.com/kgateway-dev/kgateway/v2/pkg/pluginsdk/ir"
)

func TestRedirectPath(t *testing.T) {
	tests := []struct {
		uri     string
		want    string
		wantErr string
	}{
		{
			uri:  defaultRedictURI,
			want: "/oauth2/redirect",
		},
		{
			uri:  "https://foo.com/bar/baz",
			want: "/bar/baz",
		},
		{
			uri:     "foo.com/bar/baz",
			want:    "",
			wantErr: "missing scheme",
		},
		{
			uri:     "https://foo.com/",
			want:    "",
			wantErr: "missing path",
		},
	}
	for _, tt := range tests {
		t.Run(tt.uri, func(t *testing.T) {
			a := assert.New(t)
			path, err := parseRedirectPath(tt.uri)
			a.Equal(tt.want, path)
			if tt.wantErr != "" {
				a.ErrorContains(err, tt.wantErr)
			} else {
				a.NoError(err)
			}
		})
	}
}

func TestHttpFiltersOAuth2(t *testing.T) {
	t.Run("adds oauth2 filter and auth-enabled filter to chain", func(t *testing.T) {
		plugin := &trafficPolicyPluginGwPass{
			enableAuthMetadata: true,
			oauth2PerProvider: ProviderNeededMap{
				Providers: map[string][]Provider{
					"test-filter-chain": {
						{
							Name: "test-oauth2",
							Extension: &TrafficPolicyGatewayExtensionIR{
								Name: "test-oauth2",
								OAuth2: &oauthPerProviderConfig{
									cfg: &envoyoauth2v3.OAuth2{},
								},
							},
						},
					},
				},
			},
		}
		fcc := ir.FilterChainCommon{FilterChainName: "test-filter-chain"}

		httpFilters, err := plugin.HttpFilters(ir.HttpFiltersContext{}, fcc)

		require.NoError(t, err)
		require.NotNil(t, httpFilters)
		// auth-enabled metadata filter followed by oauth2 filter
		assert.Equal(t, 2, len(httpFilters))
		assert.Equal(t, OauthEnabledFilterName, httpFilters[0].Filter.GetName())
		assert.Equal(t, filters.AfterStage(filters.AuthNStage), httpFilters[0].Stage)
		assert.Equal(t, oauthFilterName("test-oauth2"), httpFilters[1].Filter.GetName())
		assert.Equal(t, filters.BeforeStage(filters.AuthNStage), httpFilters[1].Stage)
	})
}

func TestRefDataKey(t *testing.T) {
	assert.Equal(t, "client-id", refDataKey(nil, "client-id"), "nil key falls back to default")
	assert.Equal(t, "clientID", refDataKey(new("clientID"), "client-id"), "explicit key overrides default")
}

func TestReadSecretValue(t *testing.T) {
	ext := &ir.GatewayExtension{ObjectSource: ir.ObjectSource{Namespace: "infra", Name: "my-ext"}}
	secret := &ir.Secret{
		ObjectSource: ir.ObjectSource{Namespace: "infra", Name: "creds"},
		Data: map[string][]byte{
			"clientID": []byte("the-id"),
			"empty":    {},
		},
	}

	t.Run("present key returns value", func(t *testing.T) {
		got, err := readSecretValue(secret, "clientID", ext)
		require.NoError(t, err)
		assert.Equal(t, []byte("the-id"), got)
	})

	t.Run("missing key errors", func(t *testing.T) {
		_, err := readSecretValue(secret, "client-id", ext)
		require.Error(t, err)
		assert.ErrorContains(t, err, "client-id not found or empty")
		assert.ErrorContains(t, err, "my-ext")
	})

	t.Run("empty value errors", func(t *testing.T) {
		_, err := readSecretValue(secret, "empty", ext)
		require.Error(t, err)
		assert.ErrorContains(t, err, "empty not found or empty")
	})
}

func TestResolveClientID(t *testing.T) {
	ext := &ir.GatewayExtension{ObjectSource: ir.ObjectSource{Namespace: "infra", Name: "my-ext"}}
	from := krtcollections.From{GroupKind: wellknown.GatewayExtensionGVK.GroupKind(), Namespace: ext.Namespace}

	t.Run("inline value", func(t *testing.T) {
		creds := kgwv1a1.OAuth2Credentials{ClientID: new("inline-id")}
		// The inline path does not touch the Secret index, so it is safe to pass nil collections.
		got, err := resolveClientID(krt.TestingDummyContext{}, nil, from, ext, creds)
		require.NoError(t, err)
		assert.Equal(t, "inline-id", got)
	})

	secrets := newTestSecretIndex(t, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "creds", Namespace: "infra"},
		Data: map[string][]byte{
			clientIDKey: []byte("default-id"),
			"clientID":  []byte("custom-id"),
		},
	})

	t.Run("ref with default key", func(t *testing.T) {
		creds := kgwv1a1.OAuth2Credentials{ClientIDRef: &kgwv1a1.OAuth2SecretRef{Name: "creds"}}
		got, err := resolveClientID(krt.TestingDummyContext{}, secrets, from, ext, creds)
		require.NoError(t, err)
		assert.Equal(t, "default-id", got, "default key client-id is used when key is omitted")
	})

	t.Run("ref with custom key", func(t *testing.T) {
		creds := kgwv1a1.OAuth2Credentials{ClientIDRef: &kgwv1a1.OAuth2SecretRef{Name: "creds", Key: new("clientID")}}
		got, err := resolveClientID(krt.TestingDummyContext{}, secrets, from, ext, creds)
		require.NoError(t, err)
		assert.Equal(t, "custom-id", got)
	})

	t.Run("ref to missing secret errors", func(t *testing.T) {
		creds := kgwv1a1.OAuth2Credentials{ClientIDRef: &kgwv1a1.OAuth2SecretRef{Name: "nope"}}
		_, err := resolveClientID(krt.TestingDummyContext{}, secrets, from, ext, creds)
		require.Error(t, err)
	})

	t.Run("ref with missing key errors", func(t *testing.T) {
		creds := kgwv1a1.OAuth2Credentials{ClientIDRef: &kgwv1a1.OAuth2SecretRef{Name: "creds", Key: new("absent")}}
		_, err := resolveClientID(krt.TestingDummyContext{}, secrets, from, ext, creds)
		require.Error(t, err)
		assert.ErrorContains(t, err, "absent not found or empty")
	})
}

// newTestSecretIndex builds a SecretIndex backed by the given secrets (no ReferenceGrants), for
// same-namespace lookups in unit tests. Mirrors the setup in pkg/krtcollections/secrets_test.go.
func newTestSecretIndex(t *testing.T, secrets ...*corev1.Secret) *krtcollections.SecretIndex {
	t.Helper()
	initObjs := make([]any, 0, len(secrets))
	for _, s := range secrets {
		initObjs = append(initObjs, s)
	}
	mock := krttest.NewMock(t, initObjs)
	secretCol := krttest.GetMockCollection[*corev1.Secret](mock)
	refGrantCol := krttest.GetMockCollection[*gwv1b1.ReferenceGrant](mock)
	refgrants := krtcollections.NewRefGrantIndex(refGrantCol)
	secretsCol := map[schema.GroupKind]krt.Collection[ir.Secret]{
		corev1.SchemeGroupVersion.WithKind("Secret").GroupKind(): krt.NewCollection(secretCol, func(kctx krt.HandlerContext, i *corev1.Secret) *ir.Secret {
			return &ir.Secret{
				ObjectSource: ir.ObjectSource{Kind: "Secret", Namespace: i.Namespace, Name: i.Name},
				Obj:          i,
				Data:         i.Data,
			}
		}),
	}
	idx := krtcollections.NewSecretIndex(secretsCol, refgrants)
	secretCol.WaitUntilSynced(nil)
	for !idx.HasSynced() {
	}
	return idx
}

func TestOAuth2PolicyPlugin(t *testing.T) {
	t.Run("applies oauth2 configuration to route", func(t *testing.T) {
		// Setup
		plugin := &trafficPolicyPluginGwPass{enableAuthMetadata: true}
		policy := &TrafficPolicy{
			spec: trafficPolicySpecIr{
				oauth2: &oauthIR{
					oauthPerProviderConfig: &oauthPerProviderConfig{
						cfg: &envoyoauth2v3.OAuth2{},
					},
					source: &TrafficPolicyGatewayExtensionIR{
						Name: "test-oauth2",
						OAuth2: &oauthPerProviderConfig{
							cfg: &envoyoauth2v3.OAuth2{},
						},
					},
				},
			},
		}
		pCtx := &ir.RouteContext{
			Policy: policy,
		}
		outputRoute := &envoyroutev3.Route{}

		// Execute
		err := plugin.ApplyForRoute(pCtx, outputRoute)

		// Verify
		require.NoError(t, err)
		require.NotNil(t, pCtx.TypedFilterConfig)
		oauthConfig, ok := pCtx.TypedFilterConfig[oauthFilterName("test-oauth2")]
		assert.True(t, ok)
		assert.NotNil(t, oauthConfig)
		assert.NotEmpty(t, pCtx.TypedFilterConfig[OauthEnabledFilterName])
		assert.Contains(t, fmt.Sprintf("%s", pCtx.TypedFilterConfig[OauthEnabledFilterName]),
			`\"key\":\"auth_succeeded\",\"value\":{\"stringValue\":\"true\"}}`, "oauth2_enabled must set dynamic metadata")
	})
}
