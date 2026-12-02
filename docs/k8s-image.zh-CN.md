# K8s 手动环境镜像

使用当前已集成源码，不能替换为缺少显式 JWKS URL 映射的旧官方镜像。WSL Ubuntu 当前仓库构建：

```bash
docker buildx build --load --platform linux/amd64 -f Dockerfile -t ebw-go-trust:planning-check .
go test ./pkg/registry/static -run Whitelist -count=1
```

从父工作区验证真实容器的 AuthZEN 行为：

```bash
python3 developer_tools/k8s/image_smoke.py gotrust --image ebw-go-trust:planning-check
```

检查使用回环临时 JWKS 服务、随机端口和单独容器，绑定公开测试主体、角色及 JWK，覆盖正常允许与错误主体/角色/密钥拒绝。不会操作原 GoTrust 进程或信任配置；测试中的明文 HTTP 只限明确回环映射，不是集群事实服务的 TLS 策略。持久化材料不打进镜像，`.dockerignore` 排除环境文件和私钥。
