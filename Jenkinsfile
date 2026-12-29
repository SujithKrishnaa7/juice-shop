pipeline {
  // Run on the Jenkins controller itself (we have no separate agents)
  agent any

  options {
    timestamps()                                     // timestamp every log line
    timeout(time: 75, unit: 'MINUTES')               // kill hung builds (full Semgrep scan + image build ~40 min + DAST ~10 min)
    buildDiscarder(logRotator(numToKeepStr: '15'))   // keep the last 15 builds, save disk
    disableConcurrentBuilds()                        // one build at a time (limited RAM)
  }

  // Check GitHub for new commits about every 2 minutes (no webhook = no public exposure)
  triggers { pollSCM('H/2 * * * *') }

  environment {
    // Unique image tag per branch AND build (build numbers repeat across branches/jobs).
    // Docker tags can't contain '/', so test/foo becomes test-foo.
    IMAGE = "juice-shop:ci-${(env.BRANCH_NAME ?: 'nobranch').replaceAll('[^A-Za-z0-9_.-]', '-')}-${env.BUILD_NUMBER}"
  }

  stages {
    stage('Info') {
      steps {
        sh '''
          echo "Commit: $(git rev-parse --short HEAD)"
          git log -1 --pretty='Author: %an | Message: %s'
          docker version --format 'Docker client {{.Client.Version}} / server {{.Server.Version}}'
        '''
      }
    }

    // Secrets gate: fail the build if a NEW secret appears in git history.
    // Scans only commits since the last green build; on a new branch / first build it scans
    // from the reviewed commit (devsecops/config/gitleaks-baseline-commit). Reviewed findings:
    // devsecops/config/.gitleaksignore
    stage('Secrets scan (Gitleaks)') {
      options { timeout(time: 10, unit: 'MINUTES') }   // a hung scanner fails fast, with a clear stage name
      steps {
        sh 'devsecops/scripts/gitleaks-scan.sh "${GIT_PREVIOUS_SUCCESSFUL_COMMIT:-}"'
      }
      post {
        // Keep the (redacted) report even when the gate fails, for triage
        always { archiveArtifacts artifacts: 'devsecops/reports/gitleaks.json', allowEmptyArchive: true }
      }
    }

    // SAST gate (p/default rules, ignore policy in /.semgrepignore). Policy by branch:
    //  - feature branch: findings new versus `git merge-base origin/master HEAD` (fail closed)
    //  - master: new since the last green build, PLUS a full-scope scan that must match the
    //    reviewed inventory devsecops/config/semgrep-inventory.json
    // Triage of the existing findings: devsecops/docs/semgrep-triage.md
    stage('SAST (Semgrep)') {
      options { timeout(time: 30, unit: 'MINUTES') }   // master full scan incl. test/ takes several minutes
      steps {
        sh 'devsecops/scripts/semgrep-scan.sh "${GIT_PREVIOUS_SUCCESSFUL_COMMIT:-}"'
      }
      post {
        // Both reports, also when the gate fails: incremental (semgrep-new) and full scope (semgrep-full, master only)
        always { archiveArtifacts artifacts: 'devsecops/reports/semgrep-new.json, devsecops/reports/semgrep-full.json', allowEmptyArchive: true }
      }
    }

    // SCA gate on the lock files (package-lock.json, frontend/package-lock.json), option B:
    //  - new/changed package with HIGH/CRITICAL -> fail
    //  - new CVE in an existing package -> warning, unless CRITICAL with a fix -> fail
    // Reviewed baseline: devsecops/config/trivy-baseline.json
    // Runs BEFORE the image build: a risky dependency fails in seconds, not after a ~40 min build.
    stage('SCA (Trivy fs)') {
      options { timeout(time: 15, unit: 'MINUTES') }   // first run downloads the vulnerability DB
      steps {
        sh 'devsecops/scripts/trivy-scan.sh fs'
      }
      post {
        always { archiveArtifacts artifacts: 'devsecops/reports/trivy-fs-ci.json', allowEmptyArchive: true }
      }
    }

    stage('Build image') {
      steps {
        sh 'docker build -t "$IMAGE" .'
      }
    }

    // Image gate: OS packages of the built image, fail on HIGH/CRITICAL that HAVE a fix.
    // The image is exported with `docker save`; the scanner never gets the Docker socket.
    stage('Image scan (Trivy)') {
      options { timeout(time: 10, unit: 'MINUTES') }
      steps {
        sh 'devsecops/scripts/trivy-scan.sh image "$IMAGE"'
      }
      post {
        always { archiveArtifacts artifacts: 'devsecops/reports/trivy-image-ci.json', allowEmptyArchive: true }
      }
    }

    // DAST gate: the freshly built image runs on a private network without internet (nothing
    // published), ZAP scans it passively, alerts are compared with
    // devsecops/config/zap-baseline.json. New Medium/High fails; missing required URLs fail closed.
    stage('DAST (ZAP)') {
      options { timeout(time: 20, unit: 'MINUTES') }   // ~8 min locally
      steps {
        sh 'devsecops/scripts/zap-scan.sh "$IMAGE"'
      }
      post {
        always { archiveArtifacts artifacts: 'devsecops/reports/zap-ci.json, devsecops/reports/zap-ci.html, devsecops/reports/zap-ci-urls.txt', allowEmptyArchive: true }
      }
    }

    stage('Verify image') {
      steps {
        sh 'docker image inspect "$IMAGE" --format "Built {{.Id}} | size {{.Size}} bytes"'
      }
    }
  }

  post {
    always { echo "Pipeline result: ${currentBuild.currentResult}" }
  }
}
