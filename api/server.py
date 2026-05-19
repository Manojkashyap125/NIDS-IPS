"""
REST API Server for NIDS/IPS Platform
Flask-based API for integration with external tools and dashboards.
"""

import threading
import numpy as np
from flask import Flask, jsonify, request
from flask_cors import CORS


class APIServer:
    """REST API server running in a background thread."""

    def __init__(self, detection_engine=None, alert_manager=None,
                 responder=None, nids_logger=None,
                 host="127.0.0.1", port=5000):
        self.detection_engine = detection_engine
        self.alert_manager = alert_manager
        self.responder = responder
        self.nids_logger = nids_logger
        self.host = host
        self.port = port
        self._thread = None
        self._running = False

        self.app = Flask(__name__)
        CORS(self.app)
        self._register_routes()

    def _register_routes(self):
        """Register all API endpoints."""

        @self.app.route("/api/status", methods=["GET"])
        def get_status():
            """System health check."""
            return jsonify({
                "status": "online",
                "model_loaded": self.detection_engine.is_loaded if self.detection_engine else False,
                "classes": self.detection_engine.classes if self.detection_engine else [],
                "blocked_ips": len(self.responder.blocked_ips) if self.responder else 0,
                "total_alerts": len(self.alert_manager.alerts) if self.alert_manager else 0,
            })

        @self.app.route("/api/detect", methods=["POST"])
        def detect():
            """Submit features for classification."""
            if not self.detection_engine or not self.detection_engine.is_loaded:
                return jsonify({"error": "Model not loaded"}), 503

            data = request.get_json()
            if not data or "features" not in data:
                return jsonify({"error": "Missing 'features' in request body"}), 400

            features = data["features"]
            result = self.detection_engine.predict(features)
            return jsonify(result)

        @self.app.route("/api/alerts", methods=["GET"])
        def get_alerts():
            """Retrieve alerts with optional filtering."""
            if not self.alert_manager:
                return jsonify({"error": "Alert manager not available"}), 503

            severity = request.args.get("severity")
            limit = int(request.args.get("limit", 100))
            offset = int(request.args.get("offset", 0))

            alerts = self.alert_manager.get_alerts(
                severity=severity, limit=limit, offset=offset
            )
            stats = self.alert_manager.get_stats()

            return jsonify({
                "alerts": alerts,
                "stats": stats,
                "total": len(self.alert_manager.alerts),
            })

        @self.app.route("/api/alerts/<alert_id>/acknowledge", methods=["POST"])
        def acknowledge_alert(alert_id):
            """Acknowledge a specific alert."""
            if not self.alert_manager:
                return jsonify({"error": "Alert manager not available"}), 503

            success = self.alert_manager.acknowledge_alert(alert_id)
            if success:
                return jsonify({"status": "acknowledged", "alert_id": alert_id})
            return jsonify({"error": "Alert not found"}), 404

        @self.app.route("/api/logs", methods=["GET"])
        def get_logs():
            """Retrieve system logs."""
            if not self.nids_logger:
                return jsonify({"error": "Logger not available"}), 503

            category = request.args.get("category", "system")
            lines = int(request.args.get("lines", 100))

            logs = self.nids_logger.get_recent_logs(category=category, lines=lines)
            return jsonify({"logs": logs, "category": category, "count": len(logs)})

        @self.app.route("/api/blocked", methods=["GET"])
        def get_blocked():
            """Get blocked IP list."""
            if not self.responder:
                return jsonify({"error": "Responder not available"}), 503

            return jsonify({
                "blocked_ips": self.responder.get_blocked_ips(),
                "stats": self.responder.get_stats(),
            })

        @self.app.route("/api/blocked", methods=["POST"])
        def block_ip():
            """Block an IP address."""
            if not self.responder:
                return jsonify({"error": "Responder not available"}), 503

            data = request.get_json()
            ip = data.get("ip")
            reason = data.get("reason", "Manual API block")

            if not ip:
                return jsonify({"error": "Missing 'ip' in request body"}), 400

            result = self.responder.block_ip(ip, reason)
            if result:
                return jsonify({"status": "blocked", "action": result})
            return jsonify({"error": "IP already blocked or limit reached"}), 409

        @self.app.route("/api/blocked/<ip>", methods=["DELETE"])
        def unblock_ip(ip):
            """Unblock an IP address."""
            if not self.responder:
                return jsonify({"error": "Responder not available"}), 503

            success = self.responder.unblock_ip(ip)
            if success:
                return jsonify({"status": "unblocked", "ip": ip})
            return jsonify({"error": "IP not in blocklist"}), 404

        @self.app.route("/api/model/importance", methods=["GET"])
        def get_feature_importance():
            """Get model feature importances."""
            if not self.detection_engine or not self.detection_engine.is_loaded:
                return jsonify({"error": "Model not loaded"}), 503

            importance = self.detection_engine.get_feature_importance()
            return jsonify({"feature_importance": importance})

    def start(self):
        """Start the API server in a background thread."""
        if self._running:
            return

        self._running = True
        self._thread = threading.Thread(
            target=self._run_server,
            daemon=True,
            name="api-server",
        )
        self._thread.start()

    def _run_server(self):
        """Run the Flask server (suppressing logs)."""
        import logging
        log = logging.getLogger("werkzeug")
        log.setLevel(logging.ERROR)

        try:
            self.app.run(
                host=self.host,
                port=self.port,
                debug=False,
                use_reloader=False,
            )
        except Exception as e:
            print(f"[!] API server error: {e}")
        finally:
            self._running = False

    def stop(self):
        """Stop the API server."""
        self._running = False

    @property
    def is_running(self):
        return self._running
