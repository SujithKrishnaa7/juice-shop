pipeline {
  // Run on the Jenkins controller itself (we have no separate agents)
  agent any

  options {
    timestamps()                                     // timestamp every log line
    timeout(time: 45, unit: 'MINUTES')               // kill hung builds
    buildDiscarder(logRotator(numToKeepStr: '15'))   // keep the last 15 builds, save disk
    disableConcurrentBuilds()                        // one build at a time (limited RAM)
  }

  // Check GitHub for new commits about every 2 minutes (no webhook = no public exposure)
  triggers { pollSCM('H/2 * * * *') }

  environment {
    // Unique image tag per build, so every build's artifact is traceable
    IMAGE = "juice-shop:ci-${env.BUILD_NUMBER}"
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

    // SAST gate: fail the build if the change ADDS a Semgrep finding (p/default rules).
    // Baseline = last green build, or the reviewed commit in devsecops/config/semgrep-baseline-commit.
    // Triage of the existing findings: devsecops/docs/semgrep-triage.md
    stage('SAST (Semgrep)') {
      options { timeout(time: 15, unit: 'MINUTES') }
      steps {
        sh 'devsecops/scripts/semgrep-scan.sh "${GIT_PREVIOUS_SUCCESSFUL_COMMIT:-}"'
      }
      post {
        always { archiveArtifacts artifacts: 'devsecops/reports/semgrep-new.json', allowEmptyArchive: true }
      }
    }

    // --- Security stages (Trivy fs) will be added here ---

    stage('Build image') {
      steps {
        sh 'docker build -t "$IMAGE" .'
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
