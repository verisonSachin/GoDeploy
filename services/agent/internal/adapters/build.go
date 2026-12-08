package adapters

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/godeploy/godeploy/pkg/contracts"
)

var goDirectivePattern = regexp.MustCompile(`(?m)^go\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)[\t ]*$`)

func (p *Provisioner) GoBuild(ctx context.Context, env contracts.OperationEnvelope, hooks Hooks) (contracts.OperationResult, error) {
	payload, err := decodePayload[contracts.GoBuildPayload](contracts.OpGoBuild, env.Payload)
	if err != nil {
		return failedResult(env, "invalid_payload", "invalid Go build payload", 1, err)
	}

	goVersion := strings.TrimSpace(payload.GoVersion)
	if goVersion == "" {
		goMod, readErr := p.fs.ReadFile("go.mod")
		if readErr == nil {
			if match := goDirectivePattern.FindSubmatch(goMod); len(match) == 2 {
				goVersion = string(match[1])
			}
		}
	}
	dockerfile := payload.DockerfilePath
	if payload.BuildMode == "managed" {
		goVersion = strings.TrimSpace(goVersion)
		if goVersion == "" {
			goVersion = "1.24"
		}
		dockerfile = "/tmp/godeploy-" + payload.BuildID + "-Dockerfile"
		template := managedGoDockerfile(goVersion, payload.Package, payload.CGOEnabled, payload.CGORuntimeLibs)
		if err := p.fs.WriteFileAtomic(dockerfile, []byte(template), 0o600); err != nil {
			return failedResult(env, "dockerfile_write_failed", "could not generate managed Dockerfile", 1, err)
		}
		hooks.progress("dockerfile", "generated managed Go Dockerfile", 20)
	}
	if dockerfile == "" {
		dockerfile = "Dockerfile"
	}
	buildContext := payload.BuildContext
	if buildContext == "" {
		buildContext = "."
	}

	hooks.progress("building", "starting isolated Docker build", 30)
	args := []string{"build", "--file", dockerfile, "--tag", payload.ImageName}
	if payload.CPULimit != "" {
		args = append(args, "--cpus", payload.CPULimit)
	}
	if payload.MemoryLimit != "" {
		args = append(args, "--memory", payload.MemoryLimit)
	}
	for key, value := range payload.BuildArgs {
		args = append(args, "--build-arg", key+"="+value)
	}
	args = append(args, buildContext)

	hooks.log("system", "starting Docker image build")
	stdout, stderr, code, err := p.runner.Run(ctx, "docker", args...)
	if strings.TrimSpace(stdout) != "" {
		hooks.log("stdout", redactBuildOutput(stdout))
	}
	if strings.TrimSpace(stderr) != "" {
		hooks.log("stderr", redactBuildOutput(stderr))
	}
	if err != nil || code != 0 {
		if err == nil {
			err = fmt.Errorf("docker build exited with code %d", code)
		}
		return failedResult(env, "build_failed", "Docker image build failed", code, err)
	}

	hooks.progress("digest", "inspecting immutable image reference", 85)
	digestOut, digestErrOut, digestCode, digestErr := p.runner.Run(ctx, "docker", "image", "inspect", "--format", "{{index .RepoDigests 0}}", payload.ImageName)
	digest := strings.TrimSpace(digestOut)
	if digestErr == nil && digestCode == 0 && digest != "" {
		hooks.log("stdout", "digest="+digest)
	} else if strings.TrimSpace(digestErrOut) != "" {
		hooks.log("stderr", redactBuildOutput(digestErrOut))
	}
	hooks.progress("complete", "Docker image build complete", 100)
	return succeededResult(env, fmt.Sprintf("built %s sha=%s", payload.ImageName, payload.CommitSHA)), nil
}

func (p *Provisioner) RegistryPublish(ctx context.Context, env contracts.OperationEnvelope, hooks Hooks) (contracts.OperationResult, error) {
	payload, err := decodePayload[contracts.RegistryPublishPayload](contracts.OpRegistryPublish, env.Payload)
	if err != nil {
		return failedResult(env, "invalid_payload", "invalid registry publish payload", 1, err)
	}
	hooks.progress("auth", "authenticating to container registry", 20)
	hooks.log("system", "authenticating to registry "+payload.Registry)
	stdout, stderr, code, err := p.runner.Run(ctx, "docker", "login", "--username", payload.RegistryUser, "--password", payload.RegistryToken, payload.Registry)
	if strings.TrimSpace(stdout) != "" {
		hooks.log("stdout", redactBuildOutput(stdout, payload.RegistryToken))
	}
	if strings.TrimSpace(stderr) != "" {
		hooks.log("stderr", redactBuildOutput(stderr, payload.RegistryToken))
	}
	if err != nil || code != 0 {
		if err == nil {
			err = fmt.Errorf("docker login exited with code %d", code)
		}
		return failedResult(env, "registry_auth_failed", "container registry authentication failed", code, err)
	}

	hooks.progress("push", "pushing immutable image", 60)
	hooks.log("system", "pushing "+payload.ImageRef)
	stdout, stderr, code, err = p.runner.Run(ctx, "docker", "push", payload.ImageRef)
	if strings.TrimSpace(stdout) != "" {
		hooks.log("stdout", redactBuildOutput(stdout, payload.RegistryToken))
	}
	if strings.TrimSpace(stderr) != "" {
		hooks.log("stderr", redactBuildOutput(stderr, payload.RegistryToken))
	}
	if err != nil || code != 0 {
		if err == nil {
			err = fmt.Errorf("docker push exited with code %d", code)
		}
		return failedResult(env, "registry_push_failed", "container image push failed", code, err)
	}
	hooks.progress("complete", "container image published", 100)
	return succeededResult(env, "published "+payload.ImageRef), nil
}

func managedGoDockerfile(goVersion, pkg string, cgo bool, runtimeLibs []string) string {
	cgoValue := "0"
	if cgo {
		cgoValue = "1"
	}
	var runtimeInstall string
	if cgo && len(runtimeLibs) > 0 {
		runtimeInstall = "RUN apt-get update && apt-get install -y --no-install-recommends " + strings.Join(runtimeLibs, " ") + " && rm -rf /var/lib/apt/lists/*"
	}
	return fmt.Sprintf(`FROM golang:%s-bookworm AS build
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
ENV CGO_ENABLED=%s
RUN go build -trimpath -ldflags="-s -w" -o /out/app %s

FROM debian:bookworm-slim
WORKDIR /app
%s
COPY --from=build /out/app /app/app
ENTRYPOINT ["/app/app"]
`, goVersion, cgoValue, pkg, runtimeInstall)
}

func redactBuildOutput(input string, literals ...string) string {
	for _, literal := range literals {
		if len(literal) >= 4 {
			input = strings.ReplaceAll(input, literal, "[REDACTED]")
		}
	}
	return input
}
