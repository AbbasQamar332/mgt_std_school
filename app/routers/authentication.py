from fastapi import APIRouter, Depends,HTTPException
from app.schemas.user import UserRegisterSchema,LoginSchema
from app.database import get_db
from app.models.user import User
from app.auth import make_hash, verify_hash
from app.auth import create_access_token

router = APIRouter(prefix="/auth",tags=["Authentication"])

@router.post("/register")
def register(data: UserRegisterSchema, db = Depends(get_db)):
    
    user = User(
        name = data.name,
        email = data.email,
        role= data.role,
        password = make_hash(data.password)
    )

    db.add(user)
    db.commit()
    db.refresh(user)
    return user

@router.post("/login")
def login(data:LoginSchema,db=Depends(get_db)):
    user=db.query(User).filter(User.email==data.email).first()
    if not user:
        raise HTTPException(status_code=401,detail="Invalid email")
    if not verify_hash(data.password,user.password):
            raise HTTPException(status_code=401,detail="Invalid password")
    
    token =  create_access_token({"sub":str(user.id),"email":user.email})

    return {"access_token":token, "token_type":"Bearer"}
