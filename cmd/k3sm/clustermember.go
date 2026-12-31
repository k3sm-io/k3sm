//go:build k3sm_flag_cluster_member

/*
Copyright The k3sm Authors.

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

package main

import (
	"context"
	"flag"
	"log/slog"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"k3sm.io/apis/clusterid"
	"k3sm.io/k3sm/pkg/clustermember"
)

// memberNameFlag is the server option that sets the member name.
const memberNameFlag = "member-cluster-name"

// memberName is the value of memberNameFlag, empty when it was not given. It is
// written while the server parses its arguments, before any operator starts.
var memberName clusterid.MemberName

func init() {
	serverOperators = append(serverOperators, serverOperator{name: "member-node-labels", start: startMemberNodeLabels})
	extraServerFlags = append(extraServerFlags, registerMemberNameFlag)
}

// registerMemberNameFlag binds memberNameFlag onto fs. An invalid name is a parse
// error, so a server that is given one does not start.
func registerMemberNameFlag(fs *flag.FlagSet) {
	fs.Func(memberNameFlag, "the `dns-label` this cluster is known by among several clusters, which the server writes as a label on every node; none by default", func(s string) error {
		name, err := clusterid.ParseMemberName(s)
		if err != nil {
			return err
		}
		memberName = name
		return nil
	})
}

// startMemberNodeLabels starts the operator that labels every Node with the cluster ID
// and the member name (pkg/clustermember). One that cannot be built is logged and stop
// is noStop.
func startMemberNodeLabels(ctx context.Context, restCfg *rest.Config, logger *slog.Logger) (stop func()) {
	cs, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		logger.Error("member node labels disabled", "err", err)
		return noStop
	}
	return runMemberNodeLabels(ctx, cs, memberName, logger)
}

// runMemberNodeLabels is startMemberNodeLabels with the client and the name given.
func runMemberNodeLabels(ctx context.Context, cs kubernetes.Interface, name clusterid.MemberName, logger *slog.Logger) (stop func()) {
	l, err := clustermember.New(clustermember.Config{Client: cs, Name: name, Log: logger})
	if err != nil {
		logger.Error("member node labels disabled", "err", err)
		return noStop
	}
	lCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := l.Run(lCtx); err != nil && lCtx.Err() == nil {
			logger.Error("member node labels", "err", err)
		}
	}()
	return func() {
		cancel()
		<-done
	}
}
