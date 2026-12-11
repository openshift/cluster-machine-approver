/*
Copyright 2026 Red Hat, Inc.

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

package tls

import (
	"context"
	"fmt"
	"reflect"

	configv1 "github.com/openshift/api/config/v1"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	toolscache "k8s.io/client-go/tools/cache"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

// securityProfileWatcherName identifies the watcher in the logs.
const securityProfileWatcherName = "tlssecurityprofilewatcher"

// SecurityProfileWatcher watches the APIServer object for TLS profile changes
// and invokes the configured callbacks when the profile changes.
//
// The watcher is an event handler on the APIServer informer of the manager's cache,
// so it does not depend on leader election.
// A panic in a callback is recovered and logged, it does not crash the process.
type SecurityProfileWatcher struct {
	// Client is not used by the watcher, the APIServer object is read from the manager's cache.
	//
	// Deprecated: the field is kept only for backwards compatibility and will be removed.
	client.Client

	// InitialTLSProfileSpec is the TLS profile spec that was configured when the operator started.
	InitialTLSProfileSpec configv1.TLSProfileSpec

	// InitialTLSAdherencePolicy is the TLS adherence policy that was configured when the operator started.
	InitialTLSAdherencePolicy configv1.TLSAdherencePolicy

	// OnProfileChange is a function that will be called when the TLS profile changes.
	// It receives a context, old and new TLS profile specs.
	// The context carries the watcher logger and is never cancelled.
	// This allows the caller to make decisions based on the actual profile changes.
	//
	// If the callback panics, the new profile is not persisted,
	// so the callback is invoked again on the next APIServer event.
	//
	// The most common use case for this callback is
	// to trigger a graceful shutdown of the operator
	// to make it pick up the new configuration.
	//
	// Example:
	//
	// 	// Create a context that can be cancelled when there is a need to shut down the manager.
	//  ctx, cancel := context.WithCancel(ctrl.SetupSignalHandler())
	//  defer cancel()
	//
	//  watcher := &SecurityProfileWatcher{
	// 	  OnProfileChange: func(ctx context.Context, old, new configv1.TLSProfileSpec) {
	//      logger.Infof("TLS profile has changed, initiating a shutdown to reload it. %q: %+v, %q: %+v",
	//        "old profile", old,
	//        "new profile", new,
	//      )
	//      // Cancel the outer context to trigger a graceful shutdown of the manager.
	//      cancel()
	//    },
	//  }
	OnProfileChange func(ctx context.Context, oldTLSProfileSpec, newTLSProfileSpec configv1.TLSProfileSpec)

	// OnAdherencePolicyChange is a function that will be called when the TLS adherence policy changes.
	// It receives the same context as OnProfileChange and is treated the same way if it panics.
	OnAdherencePolicyChange func(ctx context.Context, oldTLSAdherencePolicy, newTLSAdherencePolicy configv1.TLSAdherencePolicy)
}

// SetupWithManager registers the watcher as an event handler
// on the APIServer informer of the Manager's cache.
func (r *SecurityProfileWatcher) SetupWithManager(mgr ctrl.Manager) error {
	// The handler is not bound to the manager lifecycle, so there is no context to pass on.
	// Getting the informer does not wait for the cache sync, so the context is not used there either.
	ctx := log.IntoContext(context.Background(), mgr.GetLogger().WithValues("controller", securityProfileWatcherName))

	informer, err := mgr.GetCache().GetInformer(ctx, &configv1.APIServer{}, cache.BlockUntilSynced(false))
	if err != nil {
		return fmt.Errorf("failed to get APIServer informer: %w", err)
	}

	// Only watch the "cluster" APIServer object.
	onEvent := func(obj any) {
		if apiServer, ok := obj.(*configv1.APIServer); ok && apiServer.GetName() == APIServerName {
			r.handle(ctx, apiServer)
		}
	}

	if _, err := informer.AddEventHandler(toolscache.ResourceEventHandlerFuncs{
		// The initial list is delivered as add events. They are needed to detect
		// a change made between the operator reading the profile and the watcher starting.
		AddFunc: onEvent,
		UpdateFunc: func(_, newObj any) {
			onEvent(newObj)
		},
		// Nothing to do on delete, the last observed configuration stays in effect.
	}); err != nil {
		return fmt.Errorf("failed to add APIServer event handler: %w", err)
	}

	return nil
}

// handle compares the TLS configuration of the given APIServer object with the last
// observed one and invokes the callbacks for what has changed.
//
// The informer delivers events to a handler one at a time, so no locking is needed.
func (r *SecurityProfileWatcher) handle(ctx context.Context, apiServer *configv1.APIServer) {
	// The informer would crash the process on a panic in an event handler.
	// Recover from it in the same way the controller-runtime does for reconcilers.
	defer func() {
		if recovered := recover(); recovered != nil {
			for _, fn := range utilruntime.PanicHandlers {
				fn(ctx, recovered)
			}
		}
	}()

	logger := log.FromContext(ctx, "name", apiServer.GetName())

	// Get the current TLS profile spec.
	currentTLSProfileSpec, err := GetTLSProfileSpec(apiServer.Spec.TLSSecurityProfile)
	if err != nil {
		// The error depends only on the object content, so there is no point in retrying.
		// The next change of the object triggers a new event.
		logger.Error(err, "Failed to get TLS profile from APIServer")
		return
	}

	// Compare the current TLS profile spec with the initial one.
	if tlsProfileChanged := !reflect.DeepEqual(r.InitialTLSProfileSpec, currentTLSProfileSpec); tlsProfileChanged {
		// TLS profile has changed, invoke the callback if it is set.
		if r.OnProfileChange != nil {
			r.OnProfileChange(ctx, r.InitialTLSProfileSpec, currentTLSProfileSpec)
		}

		// Persist the new profile for future change detection.
		r.InitialTLSProfileSpec = currentTLSProfileSpec
	}

	// Compare the current TLS adherence policy with the initial one.
	if tlsAdherencePolicyChanged := r.InitialTLSAdherencePolicy != apiServer.Spec.TLSAdherence; tlsAdherencePolicyChanged {
		// TLS adherence policy has changed, invoke the callback if it is set.
		if r.OnAdherencePolicyChange != nil {
			r.OnAdherencePolicyChange(ctx, r.InitialTLSAdherencePolicy, apiServer.Spec.TLSAdherence)
		}

		// Persist the new adherence policy for future change detection.
		r.InitialTLSAdherencePolicy = apiServer.Spec.TLSAdherence
	}
}
