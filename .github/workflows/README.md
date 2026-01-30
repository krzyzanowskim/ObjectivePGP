# GitHub Actions Workflows

This directory contains the active CI/CD workflows for ObjectivePGP.

## Active Workflows

### 1. `objective-c-xcode.yml` - Primary Build Pipeline ✅
**Purpose:** Automated build and analysis of the ObjectivePGP framework

- **Trigger:** Push or Pull Request to `main` branch
- **Runner:** macOS-latest
- **Actions:**
  - Checkout code
  - Detect default Xcode scheme
  - Build and analyze with xcodebuild
  - Format output with xcpretty

**Status:** Active and functional

---

### 2. `static.yml` - GitHub Pages Deployment ✅
**Purpose:** Deploy documentation and static content to GitHub Pages

- **Trigger:** Push to `main` branch, manual workflow dispatch
- **Runner:** ubuntu-latest
- **Deployment URL:** https://objectivepgp.com
- **Actions:**
  - Checkout repository
  - Setup GitHub Pages
  - Upload static content
  - Deploy to Pages

**Status:** Active and functional

---

### 3. `terraform.yml` - Infrastructure as Code ⚠️
**Purpose:** Manage cloud infrastructure via Terraform Cloud

- **Trigger:** Push or Pull Request to `main` branch
- **Runner:** ubuntu-latest
- **Environment:** Production
- **Actions:**
  - Initialize Terraform
  - Format check
  - Plan infrastructure changes
  - Apply changes (on main branch push)

**Status:** Configured but requires `TF_API_TOKEN` secret

**Note:** This workflow requires a `main.tf` configuration file and Terraform Cloud setup. If not using Terraform for infrastructure management, this workflow can be disabled.

---

### 4. `label.yml` - PR Labeler ⚠️
**Purpose:** Automatically label pull requests based on changed paths

- **Trigger:** Pull request events
- **Runner:** ubuntu-latest
- **Actions:**
  - Apply labels based on modified paths

**Status:** Configured but requires `.github/labeler.yml` configuration file

**Note:** To enable this workflow, create a `.github/labeler.yml` file with label rules. If not needed, this workflow can be disabled.

---

## Workflow Maintenance

### Recently Removed (Non-applicable templates):
- `c-cpp.yml` - C/C++ CI (not applicable to Objective-C/Xcode project)
- `cmake-multi-platform.yml` - CMake builds (not used)
- `msbuild.yml` - MSBuild for Windows (not applicable)
- `msvc.yml` - Microsoft Visual C++ (not applicable)

These workflows were GitHub template files that don't apply to this Objective-C/Swift framework project.

---

## Adding New Workflows

When adding new workflows, ensure they:
1. Are relevant to the Objective-C/Swift/Xcode technology stack
2. Don't duplicate existing functionality
3. Have clear documentation in this README
4. Include appropriate error handling and notifications

---

## Support

For questions about these workflows, please:
1. Check the [DEPLOYMENT_VERIFICATION.md](../../DEPLOYMENT_VERIFICATION.md) report
2. Review the [GitHub Actions documentation](https://docs.github.com/en/actions)
3. Open an issue in the repository
