Deployment
==========

## Docker

Assume you have Docker installed.

Pull the image

```sh
docker pull ghcr.io/hyper-mcp-rs/hyper-mcp:latest
```

Create a sample config file like this, assume at `/home/ubuntu/config.json`

```json
{
  "plugins": {
    "time": {
      "url": "oci://ghcr.io/hyper-mcp-rs/time-plugin:latest"
    },
    "qr_code": {
      "url": "oci://ghcr.io/hyper-mcp-rs/qrcode-plugin:latest"
    }
  }
}
```

> 📖 **For authentication configuration and advanced options, see [RUNTIME_CONFIG.md](./RUNTIME_CONFIG.md)**

### Authentication in Docker

For production deployments with authentication, you have several options:

**Option 1: Mount keyring (Linux only)**
```sh
docker run -d \
    --name hyper-mcp \
    -p 3001:3001 \
    -v /home/ubuntu/config.json:/app/config.json \
    -v ~/.local/share/keyrings:/home/appuser/.local/share/keyrings:ro \
    ghcr.io/hyper-mcp-rs/hyper-mcp \
    --bind-address 0.0.0.0:3001 \
    --config-file /app/config.json
```

**Option 2: Use Docker secrets**
```sh
# Create secrets
echo '{"type":"basic","username":"user","password":"pass"}' | docker secret create registry_auth -

# Run with secrets
docker run -d \
    --name hyper-mcp \
    -p 3001:3001 \
    -v /home/ubuntu/config.json:/app/config.json \
    --secret registry_auth \
    ghcr.io/hyper-mcp-rs/hyper-mcp \
    --bind-address 0.0.0.0:3001 \
    --config-file /app/config.json
```

**Option 3: Environment-based credentials**
```sh
docker run -d \
    --name hyper-mcp \
    -p 3001:3001 \
    -v /home/ubuntu/config.json:/app/config.json \
    -e REGISTRY_USER="username" \
    -e REGISTRY_PASS="password" \
    ghcr.io/hyper-mcp-rs/hyper-mcp \
    --bind-address 0.0.0.0:3001 \
    --config-file /app/config.json
```

Run the container

```sh
docker run -d \
    --name hyper-mcp \
    -p 3001:3001 \
    -v /home/ubuntu/config.json:/app/config.json \
    ghcr.io/hyper-mcp-rs/hyper-mcp \
    --bind-address 0.0.0.0:3001 \
    --config-file /app/config.json
```

Note that we need to bind to `--bind-address 0.0.0.0:3001` in order to access from the host.

## GCP Cloud Run

### Prerequisites
- Google Cloud SDK installed
- Terraform installed
- A GCP project with Cloud Run and Secret Manager APIs enabled

### Configuration

1. Create a `terraform.tfvars` file with your configuration in `iac` folder:

```hcl
name       = "hyper-mcp"
project_id = "your-project-id"
region     = "asia-southeast1"  # or your preferred region
```

2. Create a config file in Secret Manager:

The config file will be automatically created and managed by Terraform. Here's an example of what it contains:

```json
{
  "plugins": {
    "time": {
      "url": "oci://ghcr.io/hyper-mcp-rs/time-plugin:latest"
    },
    "qr_code": {
      "url": "oci://ghcr.io/hyper-mcp-rs/qrcode-plugin:latest"
    }
  }
}
```

For production deployments with authentication, update the config to use Secret Manager:

```json
{
  "auths": {
    "https://private.registry.example.com": {
      "type": "basic",
      "username": "registry-user",
      "password": "registry-password"
    }
  },
  "plugins": {
    "time": {
      "url": "oci://ghcr.io/hyper-mcp-rs/time-plugin:latest"
    },
    "private_plugin": {
      "url": "https://private.registry.example.com/secure-plugin:latest",
      "runtime_config": {
        "allowed_hosts": ["private.registry.example.com"]
      }
    }
  }
}
```

3. Deploy using Terraform:

```sh
cd iac
terraform init
terraform plan
terraform apply
```

The service will be deployed with:
- Port 3001 exposed
- Config file mounted at `/app/config.json`
- Public access enabled
- Bound to 0.0.0.0:3001

### Accessing the Service

After deployment, you can get the service URL using:

```sh
terraform output url
```

The service will be accessible at the provided URL.

### Authentication with GCP Secret Manager

For secure credential management in GCP Cloud Run:

1. Store authentication credentials in Secret Manager:
```sh
# Store registry credentials
gcloud secrets create registry-auth --data-file=- <<< '{"type":"basic","username":"user","password":"pass"}'

# Store API tokens
gcloud secrets create api-token --data-file=- <<< '{"type":"token","token":"your-api-token"}'
```

2. Update your Terraform configuration to mount secrets:
```hcl
resource "google_cloud_run_service" "hyper_mcp" {
  # ... existing configuration ...

  template {
    spec {
      containers {
        # ... existing container config ...

        env {
          name = "CONFIG_FILE"
          value = "/app/config.json"
        }

        volume_mounts {
          name       = "secrets"
          mount_path = "/app/secrets"
        }
      }

      volumes {
        name = "secrets"
        secret {
          secret_name = google_secret_manager_secret.registry_auth.secret_id
        }
      }
    }
  }
}
```

## Floo

[Floo](https://getfloo.com) runs web apps in production for agents, with hosting, managed Postgres, auth, scheduled jobs, file storage, secrets/env, and logs managed through its MCP server and API. You can deploy the hyper-mcp container on Floo the same way as on GCP Cloud Run above: same image, same config file, same port.

### Prerequisites
- A Floo account and API key
- An agent (or MCP client) connected to Floo's remote MCP server at `https://api.getfloo.com/mcp` (Streamable HTTP), authenticated with OAuth or with your API key as a bearer token:

```json
{
  "mcpServers": {
    "floo": {
      "url": "https://api.getfloo.com/mcp",
      "headers": {
        "Authorization": "Bearer ${FLOO_KEY}"
      }
    }
  }
}
```

Keep the key itself in your client's secret store or environment as `FLOO_KEY`; do not commit it. See the [Floo MCP guide](https://getfloo.com/docs/guides/mcp) for setup. Floo offers a 7-day free trial.

### Configuration

1. Create a `config.json` with the plugins you want to serve, as in the Docker and Cloud Run sections:

```json
{
  "plugins": {
    "time": {
      "url": "oci://ghcr.io/hyper-mcp-rs/time-plugin:latest"
    },
    "qr_code": {
      "url": "oci://ghcr.io/hyper-mcp-rs/qrcode-plugin:latest"
    }
  }
}
```

Keep credentials out of this file. For private registries or plugins that need API tokens, store those values as Floo secrets/env vars on the app instead of in `config.json` or in the image, and reference them from each plugin's `runtime_config` (see [RUNTIME_CONFIG.md](./RUNTIME_CONFIG.md)).

2. Ask your agent to create a Floo app from this repo's `Dockerfile` (or the published `ghcr.io/hyper-mcp-rs/hyper-mcp:latest` image), include `config.json` at `/app/config.json`, and start it with the same arguments as the Cloud Run deployment:

```sh
hyper-mcp \
    --transport streamable-http \
    --bind-address 0.0.0.0:3001 \
    --config-file /app/config.json
```

The service will be deployed with:
- Port 3001 exposed
- Config file at `/app/config.json`
- Bound to 0.0.0.0:3001
- Secrets and env vars managed by Floo, with logs available through Floo

### Accessing the Service

After deployment, Floo returns the app's public URL. Point your MCP client at that URL using the streamable-http transport, and the plugins from `config.json` will be available as tools. Treat that URL as public, as with the Cloud Run deployment above: only enable plugins you are comfortable exposing, and keep plugin credentials in Floo secrets rather than in the config file.

## Production Security Considerations

### Authentication Best Practices
- **Never include credentials in Docker images or version control**
- **Use keyring authentication for local development**
- **Use cloud-native secret management for production** (AWS Secrets Manager, GCP Secret Manager, Azure Key Vault)
- **Rotate credentials regularly and update keyring/secret stores**
- **Use least-privilege access principles** for service accounts
- **Monitor authentication failures** in logs

### Container Security
- **Run containers with non-root users**
- **Use read-only filesystems where possible**
- **Limit container network access**
- **Scan images for vulnerabilities regularly**
- **Use distroless or minimal base images**

## Cloudflare Workers

Not possible yet but it's in my TODO list.
