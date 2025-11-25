#!/bin/bash
# E2EE Messaging System Runner Script

echo "🔐 End-to-End Encrypted Messaging System"
echo "========================================"
echo ""

case "$1" in
    "server")
        echo "🚀 Starting E2EE Messaging Server..."
        echo "📡 Server will be available at: http://localhost:8000"
        echo "🔗 WebSocket endpoint: ws://localhost:8000/ws"
        echo "📊 Stats page: http://localhost:8000/stats"
        echo ""
        echo "🛑 Press Ctrl+C to stop the server"
        echo ""
        cd /Users/namratha/Desktop/college/dsp/3
        /Users/namratha/Desktop/college/dsp/.venv/bin/python server.py
        ;;
    
    "web")
        echo "🌐 Starting E2EE Messaging Web Interface..."
        echo "📱 Web app will be available at: http://localhost:8503"
        echo ""
        echo "🛑 Press Ctrl+C to stop the web interface"
        echo ""
        cd /Users/namratha/Desktop/college/dsp/3
        /Users/namratha/Desktop/college/dsp/.venv/bin/streamlit run e2ee_streamlit.py --server.port 8503
        ;;
    
    "client")
        if [ -z "$2" ]; then
            echo "❌ Usage: $0 client <username>"
            echo "📝 Example: $0 client alice"
            exit 1
        fi
        
        username="$2"
        server_url="${3:-ws://localhost:8000/ws}"
        
        echo "👤 Starting client for user: $username"
        echo "🔗 Connecting to: $server_url"
        echo ""
        cd /Users/namratha/Desktop/college/dsp/3
        /Users/namratha/Desktop/college/dsp/.venv/bin/python client.py "$username" --server "$server_url"
        ;;
    
    "demo")
        echo "🎬 Demo Instructions:"
        echo ""
        echo "📱 WEB INTERFACE (Recommended):"
        echo "1️⃣ Start the server:"
        echo "   $0 server"
        echo ""
        echo "2️⃣ In another terminal, start web interface:"
        echo "   $0 web"
        echo ""
        echo "3️⃣ Open http://localhost:8503 in your browser"
        echo "4️⃣ Connect as 'alice' and start chatting!"
        echo ""
        echo "💻 COMMAND LINE INTERFACE:"
        echo "1️⃣ Start the server:"
        echo "   $0 server"
        echo ""
        echo "2️⃣ In another terminal, start first client:"
        echo "   $0 client alice"
        echo ""
        echo "3️⃣ In a third terminal, start second client:"
        echo "   $0 client bob"
        echo ""
        echo "4️⃣ In alice's client, send a message to bob:"
        echo "   /msg bob Hello Bob! This is encrypted!"
        echo ""
        echo "5️⃣ Try other commands:"
        echo "   /key bob     (show Bob's public key)"
        echo "   /users       (list known users)"
        echo "   /help        (show all commands)"
        echo "   /quit        (exit)"
        echo ""
        ;;
    
    *)
        echo "📖 Usage: $0 {server|web|client|demo}"
        echo ""
        echo "Commands:"
        echo "  server              - Start the E2EE messaging server"
        echo "  web                 - Start the Streamlit web interface"
        echo "  client <username>   - Start a command-line client"
        echo "  demo                - Show demo instructions"
        echo ""
        echo "Examples:"
        echo "  $0 server"
        echo "  $0 web"
        echo "  $0 client alice"
        echo "  $0 demo"
        echo ""
        ;;
esac
