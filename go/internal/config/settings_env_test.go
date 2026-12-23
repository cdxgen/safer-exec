package config

import "testing"

func TestSanitizeEnvKeepsSettingsNamesButNotLoaderVariables(t *testing.T) {
	env := map[string]string{
		"CARGO_REGISTRIES_CORP_TOKEN": "t",
		"NODE_OPTIONS":                "--require=x",
		"AWS_SECRET_ACCESS_KEY":       "s",
	}
	got := SanitizeEnv(env, nil, "CARGO_REGISTRIES_CORP_TOKEN", "NODE_OPTIONS")
	if len(got) != 1 || got["CARGO_REGISTRIES_CORP_TOKEN"] != "t" {
		t.Fatalf("unexpected environment names after sanitizing: %d entries", len(got))
	}
}

func TestSettingsNamesAreNotLearnedAsAllowEnvs(t *testing.T) {
	policy := OverlayExecConfigToPolicy(ExecConfig{SettingsEnvs: []string{"MAVEN_OPTS"}}, &PolicyFile{})
	if len(policy.AllowEnvs) != 0 {
		t.Fatalf("allowEnvs: %v", policy.AllowEnvs)
	}
}

func TestMergePoliciesKeepsRegistrySettings(t *testing.T) {
	merged := MergePolicies(&PolicyFile{RegistrySettings: []byte("false")}, &PolicyFile{})
	if string(merged.RegistrySettings) != "false" {
		t.Fatalf("registrySettings: %q", merged.RegistrySettings)
	}
}
