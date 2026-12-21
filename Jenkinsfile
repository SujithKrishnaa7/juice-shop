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
    // Scans only commits since the last green build (seconds); falls back to the full
    // history (~3 min) on the first build. Reviewed findings: devsecops/config/.gitleaksignore
    stage('Secrets scan (Gitleaks)') {
      steps {
        sh 'devsecops/scripts/gitleaks-scan.sh "${GIT_PREVIOUS_SUCCESSFUL_COMMIT:-}"'
      }
      post {
        // Keep the (redacted) report even when the gate fails, for triage
        always { archiveArtifacts artifacts: 'devsecops/reports/gitleaks.json', allowEmptyArchive: true }
      }
    }

    // --- Security stages (Semgrep, Trivy fs) will be added here ---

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
