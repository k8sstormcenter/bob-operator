package rulesgvr

import (
	"github.com/k8sstormcenter/sbob-go/conventions"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

var (
	Rules        = schema.GroupVersionResource{Group: conventions.GroupRules, Version: conventions.VersionRules, Resource: conventions.ResourceRules}
	RuleBindings = schema.GroupVersionResource{Group: conventions.GroupRules, Version: conventions.VersionRuntimeRuleAlertBinding, Resource: conventions.ResourceRuntimeRuleAlertBinding}
)
