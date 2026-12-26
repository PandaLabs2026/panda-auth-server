# PandaAuth.Server 镜像（IDP 核心；开发绑定 localhost:9004，生产端口由部署 env ASPNETCORE_URLS 注入，t0000 现网 10001）
#
# 跨仓构建：Server 通过相对路径引用 panda-auth-share，因此构建上下文必须是
# panda-auth 工作区根（五个仓库同级克隆）：
#   docker build -f panda-auth-server/Dockerfile .
# 上下文过滤走同目录的 Dockerfile.dockerignore（BuildKit 按 Dockerfile 名取用，
# 模式相对上下文根=工作区根）：本仓 .dockerignore 对父上下文不生效，此前 bin/obj
# 会整体进入上下文，让构建结果随构建机本地状态漂移。

# ================= 构建阶段 =================
# 基础镜像 digest 钉值，原 tag：mcr.microsoft.com/dotnet/sdk:10.0（2026-10-06 解析）
ARG HOSTED_SECURITY_REPO=panda-auth-me
FROM mcr.microsoft.com/dotnet/sdk:10.0.405@sha256:aff8e56307cc2389d1b07d60a2d9512402361d445be6e24630e1edf89ae50bcd AS build
WORKDIR /src
# Limit SDK processes only. BuildKit serializes the heavy SDK and pnpm steps
# through an empty locked cache mount shared by these build stages.
ENV DOTNET_PROCESSOR_COUNT=1 DOTNET_GCConserveMemory=7 DOTNET_GCHeapHardLimit=20000000

# restore 缓存层只覆盖实际发布的 Server → Share 项目引用图。
# 样例、测试及就绪夹具不属于运行制品，不为它们还原构建依赖。
COPY panda-auth-server/global.json \
     panda-auth-server/Directory.Build.props \
     panda-auth-server/Directory.Packages.props \
     panda-auth-server/
COPY panda-auth-server/src/PandaAuth.Server/PandaAuth.Server.csproj panda-auth-server/src/PandaAuth.Server/
COPY panda-auth-server/src/PandaAuth.AvatarWorker/PandaAuth.AvatarWorker.csproj panda-auth-server/src/PandaAuth.AvatarWorker/
COPY panda-auth-share/Directory.Build.props panda-auth-share/
COPY panda-auth-share/src/PandaAuth.Shared/PandaAuth.Shared.csproj panda-auth-share/src/PandaAuth.Shared/
RUN --mount=type=cache,id=panda-auth-server-build-slot,target=/run/build-slot,sharing=locked \
    dotnet restore panda-auth-server/src/PandaAuth.Server/PandaAuth.Server.csproj --disable-parallel -m:1 --disable-build-servers

# 全量源码层：bin/obj 已被 Dockerfile.dockerignore 挡在上下文外，restore 生成的
# obj/project.assets.json 不会被宿主产物覆盖，publish --no-restore 直接复用。
COPY panda-auth-share/ panda-auth-share/
COPY panda-auth-server/ panda-auth-server/
RUN --mount=type=cache,id=panda-auth-server-build-slot,target=/run/build-slot,sharing=locked \
    dotnet publish panda-auth-server/src/PandaAuth.Server -c Release -o /app --no-restore --nologo -m:1 --disable-build-servers -p:UseSharedCompilation=false

# ================= 运行阶段 =================
# 运行时安全补丁10.0.14；与Me共用已核验的不可变基础镜像。
FROM mcr.microsoft.com/dotnet/aspnet:10.0.16@sha256:e4f02c02f087efd118ac2d279306df7ef2c686945dd9e42e53a5666564830cd7 AS runtime
LABEL cc.pandalabs.auth.operational-protocol="1" \
      cc.pandalabs.auth.schema-floor="online-signing-v1" \
      cc.pandalabs.auth.tenant-totp-policy="1" \
      cc.pandalabs.auth.activation-migrator="admin-resource-only-v1" \
      cc.pandalabs.auth.tenant-application-admin-migrator="tenant-application-admin-only-v1" \
      cc.pandalabs.auth.activation-preservation="all-protected-rows-v1"
RUN --mount=type=cache,id=panda-auth-server-build-slot,target=/run/build-slot,sharing=locked \
    sed -i 's|http://|https://|g' /etc/apt/sources.list.d/ubuntu.sources \
    && apt-get -o Acquire::Retries=3 -o Acquire::https::Timeout=45 --error-on=any update \
    && apt-get -o Acquire::Retries=3 -o Acquire::https::Timeout=45 install -y --no-install-recommends --only-upgrade \
        apt=2.8.4ubuntu0.1 libapt-pkg6.0t64=2.8.4ubuntu0.1 \
        libc6=2.39-0ubuntu8.14 libc-bin=2.39-0ubuntu8.14 \
        login=1:4.13+dfsg1-4ubuntu3.4 passwd=1:4.13+dfsg1-4ubuntu3.4 \
    && apt-get -o Acquire::Retries=3 -o Acquire::https::Timeout=45 install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app

# 非 root 运行：aspnet 基础镜像自带 uid 1654 的 app 用户
COPY --chown=app:app --from=build /app .

# DataProtection 密钥目录必须在镜像里预建并归 app 所有：命名卷首次创建时继承的是镜像内
# 该路径的属主，目录缺失或属 root 时 app 写不进密钥，启动即失败（compose 挂载了本路径）。
RUN mkdir -p /var/lib/panda-auth/dataprotection \
    && chown app:app /var/lib/panda-auth/dataprotection

# 只绑定回环地址，公网流量一律经宿主机 Caddy 反代（禁止 0.0.0.0 裸暴露）
ENV ASPNETCORE_ENVIRONMENT=Production \
    ASPNETCORE_URLS=http://127.0.0.1:9004

EXPOSE 9004

# 镜像级探活（**仅在裸 docker run 下生效**）：deploy/docker-compose.yml 给每个服务都写了
# 容器级 healthcheck，容器级优先、会**覆盖**本指令（已实测）。两处 URL 与参数刻意同构；
# server 与此处连 start-period 都是 30s。
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD curl -fsS http://127.0.0.1:9004/healthz || exit 1

USER app

ENTRYPOINT ["dotnet", "PandaAuth.Server.dll"]

# Fleet candidate budget travels with its immutable image, including image recovery.
FROM runtime AS fleet
ENV Auth__PasswordWorkLimitEnabled=true \
    DOTNET_gcServer=0 \
    DOTNET_GCHeapHardLimit=0x5000000 \
    DOTNET_TieredCompilation=0
LABEL cc.pandalabs.auth.runtime-budget="fleet-256m-v1"

# The platform issuer serves the hosted page from its own image.
# Older coordinators still supply Me. The new platform adapter pins Account Web.
FROM node@sha256:5cbc7caba8c2c0f0bca675d1b61b9f2857e1cf1853c6164ee9dd409501a936e7 AS hosted-security-build
ARG HOSTED_SECURITY_REPO
WORKDIR /src/hosted/frontend
COPY ${HOSTED_SECURITY_REPO}/frontend/package.json ${HOSTED_SECURITY_REPO}/frontend/pnpm-lock.yaml ./
RUN --mount=type=cache,id=panda-auth-server-build-slot,target=/run/build-slot,sharing=locked \
    --mount=type=cache,id=panda-auth-me-pnpm12-store,target=/pnpm/store,sharing=locked \
    --mount=type=cache,id=panda-auth-me-pnpm12-metadata,target=/pnpm/metadata,sharing=locked \
    PNPM_CONFIG_STORE_DIR=/pnpm/store PNPM_CONFIG_CACHE_DIR=/pnpm/metadata \
    npm exec --yes --package=pnpm@12.21.0 -- pnpm install --frozen-lockfile --network-concurrency=8 --child-concurrency=1
COPY ${HOSTED_SECURITY_REPO}/frontend/ .
RUN --mount=type=cache,id=panda-auth-server-build-slot,target=/run/build-slot,sharing=locked \
    ./node_modules/.bin/tsc --noEmit && RAYON_NUM_THREADS=1 GOMAXPROCS=1 ./node_modules/.bin/vite build --mode hosted-security

FROM build AS identity-workspace-build
RUN --mount=type=cache,id=panda-auth-server-build-slot,target=/run/build-slot,sharing=locked \
    dotnet publish panda-auth-server/src/PandaAuth.IdentityWorkspace -c Release -o /identity-workspace --nologo -m:1 --disable-build-servers -p:UseSharedCompilation=false

FROM runtime AS platform-hosted-security
ARG HOSTED_SECURITY_REPO
LABEL cc.pandalabs.auth.hosted-security.repository="${HOSTED_SECURITY_REPO}"
COPY --from=hosted-security-build /src/hosted/frontend/dist/hosted-security /app/hosted-security
COPY --from=identity-workspace-build /identity-workspace /app/identity-workspace
ENV Profile__HostedSecurityBundle=/app/hosted-security

# The ordinary build retains the runtime stage's defaults.
FROM runtime AS standard
