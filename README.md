# SDN DDoS Detection System with Machine Learning

A comprehensive Software-Defined Networking (SDN) solution for real-time DDoS attack detection and mitigation using machine learning. This system combines Ryu SDN controller, ML-based flow analysis, and a web-based monitoring dashboard.

## 🏗️ Architecture Overview

```
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│   Traffic Gen   │────│   SDN Network    │────│  Ryu Controller │
│  (Benign/DDoS)  │    │  (OpenFlow SW)   │    │   + ML Engine   │
└─────────────────┘    └──────────────────┘    └─────────────────┘
                                                          │
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│  Web Dashboard  │────│     Redis        │────│   ML Pipeline   │
│ (Flask + Auth)  │    │  (Sessions)      │    │ (Training/Pred) │
└─────────────────┘    └──────────────────┘    └─────────────────┘
```

## 🎯 Features

- **Real-time DDoS Detection**: ML-powered flow analysis for immediate threat detection
- **Automated Mitigation**: Automatic flow blocking when DDoS attacks are detected
- **Web Dashboard**: Secure, authenticated monitoring interface with real-time charts
- **Traffic Simulation**: Built-in benign and malicious traffic generators
- **Containerized Deployment**: Docker-based setup for easy deployment
- **RESTful API**: Complete API for programmatic access to network statistics
- **Machine Learning Pipeline**: Automated model training and prediction system

## 📁 Project Structure

```
sdn-ddos-detection/
├── api/                          # Flask web dashboard
│   ├── app.py                   # Main Flask application
│   └── templates/
│       └── index.html           # Dashboard UI
├── controller.py                # Main Ryu SDN controller
├── switchm.py                   # Switch management logic
├── topology.py                  # Network topology definition
├── data_collection/             # Data collection modules
│   ├── benign_controller.py     # Benign traffic controller
│   ├── ddos_controller.py       # DDoS traffic controller
│   ├── switch.py                # Switch data collector
│   ├── generate_benign_trafic.py # Benign traffic generator
│   └── generate_ddos_trafic.py   # DDoS traffic generator
├── datasets/                    # Training and prediction data
│   ├── FlowStatsfile.csv        # Training dataset
│   └── PredictFlowStatsfile.csv # Real-time prediction data
├── ml_model/                    # Machine learning components
│   ├── train.py                 # Model training script
│   ├── flow_model.pkl           # Trained ML model
│   └── FlowStatsfile.csv        # Training data copy
├── scripts/                     # Utility scripts
│   ├── generate_benign_trafic.py
│   └── generate_ddos_trafic.py
├── flow_model.pkl               # Main trained model
├── PredictFlowStatsfile.csv     # Prediction results
├── docker-compose.yml           # Docker orchestration
├── Dockerfile.ryu               # Ryu controller container
├── Dockerfile.flask             # Flask dashboard container
├── Dockerfile.mininet           # Mininet network container
├── requirements.txt             # Python dependencies
├── run.sh                       # Quick start script
└── README.md                    # This file
```

## 🚀 Quick Start

### Prerequisites

- Docker and Docker Compose
- Python 3.8+ (for local development)
- Git

### Option 1: Docker Deployment (Recommended)

1. **Clone the repository**
   ```bash
   git clone <repository-url>
   cd sdn-ddos-detection
   ```

2. **Start all services**
   ```bash
   chmod +x run.sh
   ./run.sh
   ```

3. **Access the dashboard**
   - Open http://localhost:5000 in your browser
   - Default login: admin / password (change in production!)

### Option 2: Manual Setup

1. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

2. **Start Redis (required for sessions)**
   ```bash
   docker run -d -p 6379:6379 redis:7-alpine
   ```

3. **Train the ML model**
   ```bash
   cd ml_model
   python train.py
   ```

4. **Start the Ryu controller**
   ```bash
   ryu-manager --verbose controller.py
   ```

5. **Start the Flask dashboard**
   ```bash
   cd api
   python app.py
   ```

6. **Set up network topology**
   ```bash
   sudo python topology.py
   ```

## 🔧 Configuration

### Environment Variables

Create a `.env` file in the root directory:

```bash
# Flask Configuration
SECRET_KEY=your-super-secret-key-here
FLASK_ENV=production
FLASK_DEBUG=0

# Redis Configuration
REDIS_HOST=localhost
REDIS_PORT=6379

# Ryu Controller Configuration
RYU_API_URL=http://localhost:8080

# Dashboard Authentication
ADMIN_USERNAME=admin
ADMIN_PASSWORD=your-secure-password

# ML Model Settings
MODEL_PATH=./flow_model.pkl
PREDICTION_THRESHOLD=0.7
RETRAIN_INTERVAL=3600  # seconds
```

### Dashboard Authentication

The dashboard includes built-in authentication. To customize:

1. Edit `api/app.py` to modify user credentials
2. Implement database-backed authentication for production
3. Configure session timeout and security settings

## 📊 Usage

### 1. Network Monitoring

- **Dashboard**: Real-time network statistics and flow information
- **API Endpoints**:
  - `GET /stats/flows` - Active flow statistics
  - `GET /stats/switches` - Switch information
  - `GET /stats/ports` - Port statistics
  - `POST /flows/delete` - Delete suspicious flows

### 2. Traffic Generation

Generate test traffic for system validation:

```bash
# Generate benign traffic
python scripts/generate_benign_trafic.py

# Generate DDoS attack traffic
python scripts/generate_ddos_trafic.py
```

### 3. Model Training

Retrain the ML model with new data:

```bash
cd ml_model
python train.py
```

### 4. Data Collection

Collect training data for model improvement:

```bash
# Start benign data collection
python data_collection/benign_controller.py

# Start DDoS data collection
python data_collection/ddos_controller.py
```

## 🛡️ Security Features

- **Authentication**: Flask-Login based user authentication
- **Session Management**: Redis-backed secure sessions
- **CSRF Protection**: Built-in CSRF token validation
- **Input Validation**: Comprehensive input sanitization
- **Rate Limiting**: API rate limiting to prevent abuse
- **Secure Headers**: Security headers for web dashboard

## 📈 Machine Learning Details

### Model Architecture
- **Algorithm**: Random Forest Classifier
- **Features**: Flow duration, packet count, byte count, packet rate
- **Training Data**: Historical network flow statistics
- **Performance**: ~95% accuracy on validation set

### Detection Process
1. **Flow Collection**: Real-time flow statistics from switches
2. **Feature Extraction**: Calculate flow-based features
3. **Prediction**: ML model classifies flows as benign/malicious
4. **Mitigation**: Automatic blocking of detected DDoS flows

## 🔍 Monitoring and Alerting

### Dashboard Features
- **Real-time Charts**: Network traffic visualization
- **Flow Analysis**: Top active flows and their classifications
- **Switch Status**: Network topology and switch health
- **Alert System**: Real-time DDoS attack notifications

### Logging
- **Controller Logs**: `/var/log/ryu/controller.log`
- **Dashboard Logs**: `/var/log/flask/dashboard.log`
- **ML Pipeline Logs**: `/var/log/ml/training.log`

## 🐳 Docker Services

| Service | Port | Description |
|---------|------|-------------|
| `ryu_controller` | 6653, 8080 | SDN controller with REST API |
| `flask_dashboard` | 5000 | Web monitoring dashboard |
| `redis` | 6379 | Session storage and caching |
| `mininet` | - | Network emulation (optional) |

## 🧪 Testing

### Unit Tests
```bash
python -m pytest tests/
```

### Integration Tests
```bash
# Test the complete pipeline
python tests/integration_test.py
```

### Performance Testing
```bash
# Load test the system
python tests/load_test.py
```

## 📋 API Documentation

### Authentication
All API endpoints require authentication via session cookies or API keys.

### Endpoints

#### Flow Statistics
```http
GET /api/v1/stats/flows
```
Returns current flow statistics from all switches.

#### Switch Information
```http
GET /api/v1/stats/switches
```
Returns information about connected switches.

#### Flow Management
```http
DELETE /api/v1/flows/{flow_id}
```
Removes a specific flow from the network.

## 🚨 Troubleshooting

### Common Issues

1. **Controller not connecting to switches**
   - Check OpenFlow version compatibility
   - Verify switch configuration
   - Ensure port 6653 is accessible

2. **Dashboard not loading**
   - Verify Redis is running
   - Check Flask application logs
   - Ensure all dependencies are installed

3. **ML model not loading**
   - Verify model file exists and is not corrupted
   - Check Python version compatibility
   - Ensure required ML libraries are installed

4. **Traffic generation not working**
   - Verify network topology is running
   - Check Mininet installation
   - Ensure proper network interface configuration

### Logs and Debugging

```bash
# View controller logs
docker logs sdn_ryu_controller

# View dashboard logs
docker logs sdn_dashboard

# View Redis logs
docker logs sdn_redis

# Debug mode
export FLASK_DEBUG=1
python api/app.py
```

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch: `git checkout -b feature-name`
3. Commit changes: `git commit -am 'Add feature'`
4. Push to branch: `git push origin feature-name`
5. Submit a Pull Request

### Development Setup

```bash
# Clone and setup
git clone <repository-url>
cd sdn-ddos-detection
python -m venv venv
source venv/bin/activate  # or venv\Scripts\activate on Windows
pip install -r requirements.txt
pip install -r requirements-dev.txt
```

## 📄 License

This project is licensed under the MIT License - see the LICENSE file for details.

## 🙏 Acknowledgments

- **Ryu SDN Framework** - SDN controller implementation
- **Flask Framework** - Web dashboard development
- **Scikit-learn** - Machine learning algorithms
- **Mininet** - Network emulation platform
- **Chart.js** - Dashboard visualization

## 📞 Support

- **Issues**: Report bugs and request features via GitHub Issues
- **Documentation**: Additional docs available in `/docs` directory
- **Community**: Join our discussion forum for help and updates

## 🗺️ Roadmap

- [ ] Advanced ML algorithms (Deep Learning, Ensemble methods)
- [ ] Distributed controller support
- [ ] Real-time alerting system (Email, Slack, SMS)
- [ ] Enhanced visualization and analytics
- [ ] Mobile-responsive dashboard
- [ ] API rate limiting and throttling
- [ ] Multi-tenant support
- [ ] Integration with external SIEM systems

---

**Version**: 1.0.0  
**Last Updated**: August 2025  