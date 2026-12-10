import { initializeApp, getApps, getApp } from 'firebase/app';
import {
  getAuth,
  GoogleAuthProvider,
  setPersistence,
  browserLocalPersistence,
  signInWithPopup,
  signOut,
  onAuthStateChanged,
  type User as FirebaseUser,
} from 'firebase/auth';
import {
  getFirestore,
  doc,
  getDocFromServer,
  getDoc,
  getDocs,
  updateDoc,
  deleteDoc,
  writeBatch,
  collection,
  query,
  where,
  limit,
  serverTimestamp,
  increment,
} from 'firebase/firestore';
import firebaseConfig from '../firebase-applet-config.json';
import { DEPARTMENTS, isMainCreatorEmail, isPsgCollegeEmail } from './data/mockData';
import type {
  AcademicYear,
  CommunityPost,
  DepartmentCode,
  LeaderboardEntry,
  ResourceItem,
  ResourceRequest,
  StudentUser,
} from './types';

const app = getApps().length ? getApp() : initializeApp(firebaseConfig);
export const db = getFirestore(app, firebaseConfig.firestoreDatabaseId);
export const auth = getAuth(app);

// Keep user signed in across page reloads, tab closes, and browser restarts until explicit Sign Out
export const authPersistenceReady = setPersistence(auth, browserLocalPersistence).catch((err) => {
  console.warn('[Firebase Auth] Could not set local persistence:', err instanceof Error ? err.message : err);
});

export const googleProvider = new GoogleAuthProvider();
googleProvider.setCustomParameters({
  hd: 'psgitech.ac.in',
  prompt: 'select_account',
});

export enum OperationType {
  CREATE = 'create',
  UPDATE = 'update',
  DELETE = 'delete',
  LIST = 'list',
  GET = 'get',
  WRITE = 'write',
}

export interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId?: string | null;
    email?: string | null;
    emailVerified?: boolean | null;
    isAnonymous?: boolean | null;
    tenantId?: string | null;
    providerInfo?: {
      providerId?: string | null;
      email?: string | null;
    }[];
  };
}

export function handleFirestoreError(error: unknown, operationType: OperationType, path: string | null): never {
  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth.currentUser?.uid,
      email: auth.currentUser?.email,
      emailVerified: auth.currentUser?.emailVerified,
      isAnonymous: auth.currentUser?.isAnonymous,
      tenantId: auth.currentUser?.tenantId,
      providerInfo:
        auth.currentUser?.providerData?.map((provider) => ({
          providerId: provider.providerId,
          email: provider.email,
        })) || [],
    },
    operationType,
    path,
  };
  console.error('Firestore Error: ', JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

async function testConnection() {
  try {
    await getDocFromServer(doc(db, 'test', 'connection'));
  } catch (error) {
    if (error instanceof Error && error.message.includes('the client is offline')) {
      console.error('Please check your Firebase configuration.');
    }
  }
}
void testConnection();

export {
  signInWithPopup,
  signOut,
  onAuthStateChanged,
  type FirebaseUser,
};

const VALID_DEPTS = new Set<DepartmentCode>(DEPARTMENTS.map((d) => d.code));
const VALID_YEARS = new Set<AcademicYear>(['1st Year', '2nd Year', '3rd Year', '4th Year']);

function sanitizeId(raw: string): string {
  const cleaned = String(raw || '').replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 128);
  return cleaned || `id_${Date.now()}`;
}

function inferRegNoFromEmail(email: string): string {
  const prefix = email.split('@')[0]?.trim() || 'PSGITECH';
  return prefix.toUpperCase().slice(0, 40) || 'PSGITECH';
}

function inferNameFromFirebaseUser(fbUser: FirebaseUser): string {
  const display = (fbUser.displayName || '').trim();
  if (display) return display.slice(0, 120);
  const email = (fbUser.email || '').trim();
  return (email.split('@')[0] || 'PSG iTech Student').slice(0, 120);
}

function normalizeDept(val: unknown): DepartmentCode {
  if (typeof val === 'string' && VALID_DEPTS.has(val as DepartmentCode)) {
    return val as DepartmentCode;
  }
  return 'CSE';
}

function normalizeYear(val: unknown): AcademicYear {
  if (typeof val === 'string' && VALID_YEARS.has(val as AcademicYear)) {
    return val as AcademicYear;
  }
  return '2nd Year';
}

export async function ensureFirestoreUserProfile(
  fbUser: FirebaseUser,
  overrides?: Partial<{
    name: string;
    regNo: string;
    phone: string;
    whatsapp: string;
    department: DepartmentCode;
    academicYear: AcademicYear;
    semester: string;
    bio: string;
  }>
): Promise<StudentUser> {
  const uid = fbUser.uid;
  const email = (fbUser.email || '').trim().toLowerCase();
  if (!isPsgCollegeEmail(email)) {
    throw new Error('Access restricted to @psgitech.ac.in accounts only.');
  }

  const userPath = `users/${uid}`;
  const publicPath = `users_public/${uid}`;
  const userRef = doc(db, 'users', uid);
  const publicRef = doc(db, 'users_public', uid);

  let snap;
  try {
    snap = await getDoc(userRef);
  } catch (err) {
    handleFirestoreError(err, OperationType.GET, userPath);
  }

  if (snap.exists()) {
    const data = snap.data() as Record<string, unknown>;
    return {
      id: uid,
      name: String(data.name || inferNameFromFirebaseUser(fbUser)),
      email: String(data.email || email).toLowerCase(),
      regNo: String(data.regNo || inferRegNoFromEmail(email)),
      phone: typeof data.phone === 'string' ? data.phone : '',
      whatsapp: typeof data.whatsapp === 'string' ? data.whatsapp : '',
      department: normalizeDept(data.department),
      academicYear: normalizeYear(data.academicYear),
      semester: String(data.semester || 'Sem 4'),
      role: isMainCreatorEmail(email) ? 'admin' : data.role === 'admin' ? 'admin' : 'student',
      verified: Boolean(data.verified ?? fbUser.emailVerified),
      greenPoints: typeof data.greenPoints === 'number' ? data.greenPoints : 120,
      bio: typeof data.bio === 'string' ? data.bio : '',
      banned: Boolean(data.banned),
      banReason: typeof data.banReason === 'string' ? data.banReason : undefined,
    };
  }

  const name = (overrides?.name || inferNameFromFirebaseUser(fbUser)).slice(0, 120);
  const regNo = (overrides?.regNo || inferRegNoFromEmail(email)).slice(0, 40);
  const department = normalizeDept(overrides?.department);
  const academicYear = normalizeYear(overrides?.academicYear);
  const semester = (overrides?.semester || 'Sem 4').slice(0, 20);
  const phone = (overrides?.phone || '').slice(0, 32);
  const whatsapp = (overrides?.whatsapp || phone).slice(0, 32);
  const role: 'student' | 'admin' = isMainCreatorEmail(email) ? 'admin' : 'student';
  const greenPoints = 120;

  try {
    const batch = writeBatch(db);
    batch.set(userRef, {
      uid,
      name,
      email,
      regNo,
      phone,
      whatsapp,
      department,
      academicYear,
      semester,
      role,
      verified: true,
      greenPoints,
      bio: (overrides?.bio || '').slice(0, 500),
      banned: false,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
    batch.set(publicRef, {
      uid,
      name,
      department,
      academicYear,
      greenPoints,
      verified: true,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
    await batch.commit();
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, `${userPath} & ${publicPath}`);
  }

  return {
    id: uid,
    name,
    email,
    regNo,
    phone,
    whatsapp,
    department,
    academicYear,
    semester,
    role,
    verified: true,
    greenPoints,
    bio: overrides?.bio || '',
    banned: false,
  };
}

export async function updateFirestoreUserProfile(
  uid: string,
  updates: Partial<{
    name: string;
    regNo: string;
    phone: string;
    whatsapp: string;
    department: DepartmentCode;
    academicYear: AcademicYear;
    semester: string;
    bio: string;
    greenPoints: number;
  }>
): Promise<void> {
  const privatePayload: Record<string, unknown> = { updatedAt: serverTimestamp() };
  const publicPayload: Record<string, unknown> = { updatedAt: serverTimestamp() };
  let hasPublicChange = false;

  if (typeof updates.name === 'string' && updates.name.trim()) {
    const val = updates.name.trim().slice(0, 120);
    privatePayload.name = val;
    publicPayload.name = val;
    hasPublicChange = true;
  }
  if (typeof updates.regNo === 'string' && updates.regNo.trim()) {
    privatePayload.regNo = updates.regNo.trim().slice(0, 40);
  }
  if (typeof updates.phone === 'string') {
    privatePayload.phone = updates.phone.trim().slice(0, 32);
  }
  if (typeof updates.whatsapp === 'string') {
    privatePayload.whatsapp = updates.whatsapp.trim().slice(0, 32);
  }
  if (updates.department) {
    const dept = normalizeDept(updates.department);
    privatePayload.department = dept;
    publicPayload.department = dept;
    hasPublicChange = true;
  }
  if (updates.academicYear) {
    const yr = normalizeYear(updates.academicYear);
    privatePayload.academicYear = yr;
    publicPayload.academicYear = yr;
    hasPublicChange = true;
  }
  if (typeof updates.semester === 'string' && updates.semester.trim()) {
    privatePayload.semester = updates.semester.trim().slice(0, 20);
  }
  if (typeof updates.bio === 'string') {
    privatePayload.bio = updates.bio.trim().slice(0, 500);
  }
  if (typeof updates.greenPoints === 'number' && Number.isFinite(updates.greenPoints) && updates.greenPoints >= 0) {
    const gp = Math.min(1000000, Math.round(updates.greenPoints));
    privatePayload.greenPoints = gp;
    publicPayload.greenPoints = gp;
    hasPublicChange = true;
  }

  try {
    const batch = writeBatch(db);
    batch.update(doc(db, 'users', uid), privatePayload);
    if (hasPublicChange) {
      batch.update(doc(db, 'users_public', uid), publicPayload);
    }
    await batch.commit();
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, `users/${uid}`);
  }
}

export async function fetchFirestoreLeaderboard(): Promise<LeaderboardEntry[]> {
  if (!auth.currentUser) return [];
  const path = 'users_public';
  try {
    const q = query(collection(db, path), where('verified', '==', true), limit(50));
    const snap = await getDocs(q);
    return snap.docs.map((d) => {
      const data = d.data();
      return {
        id: String(data.uid || d.id),
        name: String(data.name || 'PSG iTech Student'),
        email: '',
        department: normalizeDept(data.department),
        greenPoints: typeof data.greenPoints === 'number' ? data.greenPoints : 0,
        verified: Boolean(data.verified),
      };
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, path);
  }
}

export async function syncResourceListingToFirestore(item: ResourceItem, isNew: boolean): Promise<void> {
  const uid = auth.currentUser?.uid;
  if (!uid) return;
  const docId = sanitizeId(item.id);
  const path = `resources/${docId}`;
  const ref = doc(db, 'resources', docId);
  const tags = Array.isArray(item.tags)
    ? item.tags.filter((t): t is string => typeof t === 'string' && t.trim().length > 0).slice(0, 10)
    : [];

  try {
    if (isNew) {
      const batch = writeBatch(db);
      batch.set(ref, {
        id: docId,
        name: item.name.slice(0, 160),
        description: item.description.slice(0, 2000),
        category: item.category.slice(0, 100),
        originalPrice: Math.max(0, Math.min(1000000, Number(item.originalPrice) || 0)),
        price: Math.max(0, Math.min(1000000, Number(item.price) || 0)),
        condition: item.condition,
        department: normalizeDept(item.department),
        academicYear: normalizeYear(item.academicYear),
        semester: item.semester.slice(0, 20),
        quantity: Math.max(0, Math.min(1000, Number(item.quantity) || 1)),
        action: item.action,
        sellerId: uid,
        sellerName: item.sellerName.slice(0, 120),
        status: item.status,
        views: Math.max(0, Number(item.views) || 0),
        tags,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
      await batch.commit();
    } else {
      const existingSnap = await getDoc(ref);
      if (existingSnap.exists()) {
        await updateDoc(ref, {
          name: item.name.slice(0, 160),
          description: item.description.slice(0, 2000),
          category: item.category.slice(0, 100),
          originalPrice: Math.max(0, Math.min(1000000, Number(item.originalPrice) || 0)),
          price: Math.max(0, Math.min(1000000, Number(item.price) || 0)),
          condition: item.condition,
          department: normalizeDept(item.department),
          academicYear: normalizeYear(item.academicYear),
          semester: item.semester.slice(0, 20),
          quantity: Math.max(0, Math.min(1000, Number(item.quantity) || 1)),
          action: item.action,
          status: item.status,
          tags,
          updatedAt: serverTimestamp(),
        });
      }
    }
  } catch (err) {
    console.warn(`[Firestore Sync] Resource sync skipped for ${path}:`, err instanceof Error ? err.message : err);
  }
}

export async function deleteResourceFromFirestore(resourceId: string): Promise<void> {
  if (!auth.currentUser) return;
  const docId = sanitizeId(resourceId);
  const ref = doc(db, 'resources', docId);
  try {
    const snap = await getDoc(ref);
    if (snap.exists()) {
      await deleteDoc(ref);
    }
  } catch (err) {
    console.warn(`[Firestore Sync] Resource delete skipped:`, err instanceof Error ? err.message : err);
  }
}

export async function syncRequestToFirestore(reqItem: ResourceRequest): Promise<void> {
  const uid = auth.currentUser?.uid;
  if (!uid) return;
  const docId = sanitizeId(reqItem.id);
  const ref = doc(db, 'requests', docId);
  try {
    const batch = writeBatch(db);
    batch.set(ref, {
      id: docId,
      requesterId: uid,
      requesterName: reqItem.requesterName.slice(0, 120),
      title: reqItem.title.slice(0, 160),
      description: reqItem.description.slice(0, 1500),
      category: reqItem.category.slice(0, 100),
      department: normalizeDept(reqItem.department),
      academicYear: normalizeYear(reqItem.academicYear),
      budget: Math.max(0, Math.min(1000000, Number(reqItem.budget) || 0)),
      urgency: reqItem.urgency,
      responses: Math.max(0, Number(reqItem.responses) || 0),
      status: 'Open',
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
    await batch.commit();
  } catch (err) {
    console.warn('[Firestore Sync] Request sync skipped:', err instanceof Error ? err.message : err);
  }
}

export async function syncPostToFirestore(post: CommunityPost): Promise<void> {
  const uid = auth.currentUser?.uid;
  if (!uid) return;
  const docId = sanitizeId(post.id);
  const ref = doc(db, 'posts', docId);
  try {
    const batch = writeBatch(db);
    batch.set(ref, {
      id: docId,
      authorId: uid,
      author: post.author.slice(0, 120),
      department: normalizeDept(post.department),
      channel: post.channel.slice(0, 80),
      type: post.type.slice(0, 60),
      title: post.title.slice(0, 180),
      body: post.body.slice(0, 3000),
      likes: Math.max(0, Number(post.likes) || 0),
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
    await batch.commit();
  } catch (err) {
    console.warn('[Firestore Sync] Post sync skipped:', err instanceof Error ? err.message : err);
  }
}

export async function incrementPostLikesInFirestore(postId: string): Promise<void> {
  if (!auth.currentUser) return;
  const docId = sanitizeId(postId);
  try {
    const snap = await getDoc(doc(db, 'posts', docId));
    if (snap.exists()) {
      await updateDoc(doc(db, 'posts', docId), {
        likes: increment(1),
        updatedAt: serverTimestamp(),
      });
    }
  } catch {
    // Non-blocking sync
  }
}
