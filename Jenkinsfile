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

    // --- Security stages (Gitleaks, Semgrep, Trivy fs) will be added here ---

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
