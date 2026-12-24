"""WebSocket live state feed."""
from fastapi import APIRouter, WebSocket, WebSocketDisconnect
import asyncio, json
from app.api.routes import state

router = APIRouter()

@router.websocket("/ws")
async def live(websocket: WebSocket):
    await websocket.accept()
    try:
        while True:
            await websocket.send_text(json.dumps(state, default=str))
            await asyncio.sleep(2)
    except (WebSocketDisconnect, RuntimeError): pass
