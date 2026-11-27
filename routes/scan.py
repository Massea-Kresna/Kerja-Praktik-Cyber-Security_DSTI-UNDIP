from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from typing import List, Optional
from datetime import datetime, timedelta
import json

# Import fungsi worker Celery dan Database Manager
from scanner.celery_pentest_scheduler import scan_specific_target
import db_manager

router = APIRouter()

# ==========================================
# 1. PYDANTIC MODELS (Skema Payload JSON)
# ==========================================
class ScanNowPayload(BaseModel):
    targets: List[str]
    scan_type: str = "deep"
    scan_category: str = "web"

class ScheduleOncePayload(BaseModel):
    targets: List[str]
    scan_type: str = "deep"
    scan_category: str = "web"
    scheduled_time: datetime
    created_by: str = "admin@undip.ac.id" # Sesuaikan dengan sistem Auth Anda

class ScheduleRecurringPayload(BaseModel):
    targets: List[str]
    scan_type: str = "deep"
    scan_category: str = "web"
    start_time: datetime
    duration_hours: int
    created_by: str = "admin@undip.ac.id"


# ==========================================
# 2. ENDPOINT FASTAPI
# ==========================================

# TIPE 1: EKSEKUSI LANGSUNG
@router.post("/api/scans/launch-now")
async def launch_scan_now(payload: ScanNowPayload):
    """
    Eksekusi detik ini juga. FastAPI tidak menunggui proses scan.
    """
    try:
        # Loop untuk mendukung multi-domain sekaligus (bulk scan)
        for target in payload.targets:
            # Melempar tugas langsung ke antrean Redis detik ini juga
            scan_specific_target.delay(target, payload.scan_type, payload.scan_category)
        
        return {
            "status": "success", 
            "message": f"{len(payload.targets)} target telah dilempar ke antrean Celery untuk dieksekusi sekarang."
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# TIPE 2: JADWAL KALENDER TUNGGAL (ETA)
@router.post("/api/scans/schedule-eta")
async def schedule_eta_scan(payload: ScheduleOncePayload):
    """
    Celery akan menahan eksekusi di Redis hingga waktu 'scheduled_time' tiba.
    """
    try:
        # 1. Masukkan tugas ke Redis dengan fitur ETA
        for target in payload.targets:
            scan_specific_target.apply_async(
                args=[target, payload.scan_type, payload.scan_category], 
                eta=payload.scheduled_time
            )
        
        # 2. Catat ke Database PostgreSQL agar riwayat muncul di UI
        targets_json = json.dumps(payload.targets)
        db_manager.create_schedule_record(
            scan_category=payload.scan_category,
            scan_type=payload.scan_type,
            targets=targets_json,
            scheduled_at=payload.scheduled_time,
            frequency="once",
            status="pending",
            created_by=payload.created_by,
            window_end_at=None
        )
        
        return {
            "status": "success", 
            "message": f"Tugas masuk ke Redis dan akan tereksekusi pada {payload.scheduled_time}"
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# TIPE 3: JADWAL BERULANG (Durasi)
@router.post("/api/scans/schedule-recurring")
async def schedule_recurring_scan(payload: ScheduleRecurringPayload):
    """
    Hanya memasukkan pengaturan ke dalam Database. 
    Task `check_dynamic_schedules` di Celery Beat yang akan mengeksekusinya setiap menit.
    """
    try:
        # Hitung batas waktu akhir eksekusi (window_end_at)
        end_time = payload.start_time + timedelta(hours=payload.duration_hours)
        
        # Simpan ke PostgreSQL
        targets_json = json.dumps(payload.targets)
        db_manager.create_schedule_record(
            scan_category=payload.scan_category,
            scan_type=payload.scan_type,
            targets=targets_json,
            scheduled_at=payload.start_time,
            frequency="recurring",
            status="pending",
            created_by=payload.created_by,
            window_end_at=end_time
        )
        
        return {
            "status": "success", 
            "message": f"Jadwal berulang berhasil disimpan. Dimulai dari {payload.start_time} s/d {end_time}."
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))