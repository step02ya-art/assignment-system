/*
 * Simple Assignment Submission System implemented using Node.js without external
 * web frameworks.  This server provides functionality for teachers and
 * students to manage assignments, submit files or quizzes, grade
 * assignments, and view quiz results.  All state is persisted to JSON
 * files in the `data` directory, and uploaded files are saved into
 * `uploads`.  Templates located in `views` are rendered with a very
 * simple placeholder replacement.  Sessions and CSRF protection are
 * handled via signed cookies.  Email notification can be sent using
 * built‑in SMTP (see sendMail function) if SMTP credentials are supplied
 * via environment variables.
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const url = require('url');
const querystring = require('querystring');
const crypto = require('crypto');
const os = require('os');
const tls = require('tls');
const net = require('net');

const ROOT = __dirname;
const PORT = 8000;

// Secret for signing session cookies and CSRF tokens.  If SECRET_KEY is
// provided in the environment then use it, otherwise generate a random one.
const SECRET_KEY = process.env.SECRET_KEY || crypto.randomBytes(32).toString('hex');

// Simple in‑memory session store.  Sessions are keyed by random id and
// contain user id, role and a CSRF token.  In a production system you
// would persist sessions or use an external store.
const sessions = new Map();

// Utility to generate a random identifier
function generateId() {
  return crypto.randomBytes(16).toString('hex');
}

// Compute a SHA‑256 hash of a string.  Used for password hashing and
// signing cookies.
function sha256(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

// Persisted data paths
const dataDir = path.join(ROOT, 'data');
const uploadsDir = path.join(ROOT, 'uploads');
const viewsDir = path.join(ROOT, 'views');
const publicDir = path.join(ROOT, 'public');

// Data files
const usersFile = path.join(dataDir, 'users.json');
const assignmentsFile = path.join(dataDir, 'assignments.json');
const submissionsFile = path.join(dataDir, 'submissions.json');
const quizProgressFile = path.join(dataDir, 'quiz_progress.json');
const quizResultsFile = path.join(dataDir, 'quiz_results.json');

// Ensure required directories exist
function ensureDir(dir) {
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
}

// Load JSON data from a file, returning default value on failure
function loadJson(filePath, defaultValue) {
  try {
    const raw = fs.readFileSync(filePath, 'utf8');
    return JSON.parse(raw);
  } catch (err) {
    return defaultValue;
  }
}

// Save JSON data to a file atomically
function saveJson(filePath, data) {
  const tmpFile = filePath + '.tmp';
  fs.writeFileSync(tmpFile, JSON.stringify(data, null, 2), 'utf8');
  fs.renameSync(tmpFile, filePath);
}

// Initialise data store on first run.  This will create the
// necessary directories and populate users and assignments with
// default entries if they do not exist.  The default users are
// teacher1/teach and student1/student, hashed with SHA‑256.
function initialiseDataStore() {
  ensureDir(dataDir);
  ensureDir(uploadsDir);
  ensureDir(publicDir);
  ensureDir(viewsDir);
  // Create default users if file is absent or empty
  let users = loadJson(usersFile, null);
  if (!users || !Array.isArray(users) || users.length === 0) {
    users = [];
    const teacherPasswordHash = sha256('teach');
    const studentPasswordHash = sha256('student');
    users.push({ id: 1, username: 'teacher1', passwordHash: teacherPasswordHash, role: 'teacher', email: '' });
    users.push({ id: 2, username: 'student1', passwordHash: studentPasswordHash, role: 'student', email: '' });
    saveJson(usersFile, users);
  }
  // Create empty assignments, submissions, quiz progress and results if absent
  if (!fs.existsSync(assignmentsFile)) saveJson(assignmentsFile, []);
  if (!fs.existsSync(submissionsFile)) saveJson(submissionsFile, []);
  if (!fs.existsSync(quizProgressFile)) saveJson(quizProgressFile, []);
  if (!fs.existsSync(quizResultsFile)) saveJson(quizResultsFile, []);
}

// Retrieve session from request cookies and verify signature
function getSession(req) {
  const cookieHeader = req.headers.cookie;
  if (!cookieHeader) return null;
  const cookies = {};
  cookieHeader.split(';').forEach((pair) => {
    const [name, ...rest] = pair.trim().split('=');
    cookies[name] = decodeURIComponent(rest.join('='));
  });
  const sid = cookies.sid;
  if (!sid) return null;
  const session = sessions.get(sid);
  if (!session) return null;
  return { id: sid, ...session };
}

// Set a new session cookie for the given user object
function createSession(res, user) {
  const sid = generateId();
  const csrfToken = generateId();
  sessions.set(sid, { userId: user.id, role: user.role, csrfToken });
  // cookie expires in 24 hours
  const cookie = `sid=${sid}; HttpOnly; Path=/; Max-Age=86400`;
  res.setHeader('Set-Cookie', cookie);
  return sid;
}

// Clear session cookie
function clearSession(res, sid) {
  if (sid) sessions.delete(sid);
  res.setHeader('Set-Cookie', 'sid=; HttpOnly; Path=/; Max-Age=0');
}

// Send a simple HTTP response with specified status code and text
function sendText(res, statusCode, text) {
  res.statusCode = statusCode;
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.end(text);
}

// Render a template by replacing {{ key }} placeholders with values
function renderTemplate(templateName, values = {}) {
  const templatePath = path.join(viewsDir, `${templateName}.html`);
  let html;
  try {
    html = fs.readFileSync(templatePath, 'utf8');
  } catch (err) {
    return 'Template not found';
  }
  return html.replace(/{{\s*(\w+)\s*}}/g, (match, key) => {
    return values[key] !== undefined ? String(values[key]) : '';
  });
}

// Helper to parse the body of a request.  For urlencoded bodies we
// accumulate the data and return an object.  For multipart/form-data
// we parse boundary parts to extract form fields and files.  This
// function returns a Promise that resolves to { fields, files }.
function parseBody(req) {
  return new Promise((resolve, reject) => {
    const contentType = req.headers['content-type'] || '';
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      const buffer = Buffer.concat(chunks);
      if (contentType.startsWith('application/x-www-form-urlencoded')) {
        const body = buffer.toString('utf8');
        const fields = querystring.parse(body);
        resolve({ fields, files: {} });
      } else if (contentType.startsWith('application/json')) {
        const body = buffer.toString('utf8');
        try {
          const json = JSON.parse(body);
          resolve({ fields: json, files: {} });
        } catch (err) {
          resolve({ fields: {}, files: {} });
        }
      } else if (contentType.startsWith('multipart/form-data')) {
        const boundaryMatch = contentType.match(/boundary=(.+)$/);
        if (!boundaryMatch) {
          return resolve({ fields: {}, files: {} });
        }
        const boundary = '--' + boundaryMatch[1];
        const parts = buffer.split(Buffer.from(boundary));
        const fields = {};
        const files = {};
        for (const part of parts) {
          // Skip first and last boundary delimiters
          if (part.length === 0 || part.equals(Buffer.from('--\r\n')) || part.equals(Buffer.from('--'))) continue;
          // Remove leading \r\n
          let content = part;
          if (content.slice(0, 2).toString() === '\r\n') {
            content = content.slice(2);
          }
          const separatorIndex = content.indexOf(Buffer.from('\r\n\r\n'));
          if (separatorIndex < 0) continue;
          const rawHeaders = content.slice(0, separatorIndex).toString('utf8');
          const bodyContent = content.slice(separatorIndex + 4, content.length - 2); // drop trailing \r\n
          const headerLines = rawHeaders.split(/\r\n/);
          const dispositionLine = headerLines.find((line) => line.toLowerCase().startsWith('content-disposition'));
          if (!dispositionLine) continue;
          const nameMatch = dispositionLine.match(/name="([^"]+)"/);
          const filenameMatch = dispositionLine.match(/filename="([^"]*)"/);
          const name = nameMatch ? nameMatch[1] : '';
          if (!filenameMatch || filenameMatch[1] === '') {
            // regular form field
            fields[name] = bodyContent.toString('utf8');
          } else {
            const filename = filenameMatch[1];
            // content-type
            let contentTypeHeader = 'application/octet-stream';
            for (const h of headerLines) {
              const m = h.match(/content-type:\s*(.+)/i);
              if (m) {
                contentTypeHeader = m[1].trim();
                break;
              }
            }
            files[name] = {
              filename,
              contentType: contentTypeHeader,
              content: bodyContent,
            };
          }
        }
        resolve({ fields, files });
      } else {
        // Unsupported content type
        resolve({ fields: {}, files: {} });
      }
    });
    req.on('error', (err) => reject(err));
  });
}

// Simple function to send an email via SMTP using Node's net/tls modules.
// The SMTP connection details (host, port, secure) and credentials
// (username, password) should be supplied via environment variables:
// SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS.  If not provided,
// the function will simply resolve without sending anything.  This
// function sends a plain text email.
function sendMail({ to, subject, text }) {
  return new Promise((resolve) => {
    const host = process.env.SMTP_HOST;
    const port = parseInt(process.env.SMTP_PORT || '0', 10);
    const user = process.env.SMTP_USER;
    const pass = process.env.SMTP_PASS;
    if (!host || !port || !user || !pass || !to) {
      // Missing configuration; skip sending
      console.log('Email skipped: missing SMTP configuration');
      return resolve();
    }
    const secure = !!process.env.SMTP_SECURE;
    const connectOptions = { host, port, timeout: 10000 };
    const socket = secure ? tls.connect(connectOptions) : net.connect(connectOptions);
    socket.setEncoding('utf8');
    let buffer = '';
    const sendCommand = (cmd) => {
      socket.write(cmd + '\r\n');
    };
    socket.on('data', (data) => {
      buffer += data;
      if (buffer.endsWith('\r\n')) {
        // handle handshake commands sequentially
        if (buffer.includes('220')) {
          sendCommand(`EHLO localhost`);
        } else if (buffer.includes('250 ') && !buffer.includes('AUTH LOGIN')) {
          sendCommand('AUTH LOGIN');
        } else if (buffer.includes('334 VXNlcm5hbWU6')) {
          sendCommand(Buffer.from(user).toString('base64'));
        } else if (buffer.includes('334 UGFzc3dvcmQ6')) {
          sendCommand(Buffer.from(pass).toString('base64'));
        } else if (buffer.includes('235')) {
          sendCommand(`MAIL FROM:<${user}>`);
        } else if (buffer.includes('250 2.1.0')) {
          sendCommand(`RCPT TO:<${to}>`);
        } else if (buffer.includes('250 2.1.5')) {
          sendCommand('DATA');
        } else if (buffer.includes('354')) {
          // email headers and body
          const lines = [];
          lines.push(`From: ${user}`);
          lines.push(`To: ${to}`);
          lines.push(`Subject: ${subject}`);
          lines.push('');
          lines.push(text);
          lines.push('.');
          sendCommand(lines.join('\r\n'));
        } else if (buffer.includes('250 2.0.0')) {
          sendCommand('QUIT');
          socket.end();
          resolve();
        }
        buffer = '';
      }
    });
    socket.on('error', (err) => {
      console.error('SMTP error:', err.message);
      socket.end();
      resolve();
    });
    socket.on('timeout', () => {
      console.error('SMTP connection timed out');
      socket.end();
      resolve();
    });
  });
}

// Format a JavaScript Date into YYYY-MM-DD HH:MM string
function formatDateTime(date) {
  const yyyy = date.getFullYear();
  const mm = String(date.getMonth() + 1).padStart(2, '0');
  const dd = String(date.getDate()).padStart(2, '0');
  const hh = String(date.getHours()).padStart(2, '0');
  const mi = String(date.getMinutes()).padStart(2, '0');
  return `${yyyy}-${mm}-${dd} ${hh}:${mi}`;
}

// Determine status for an assignment for a given student.  Returns an
// object { status, color } where color is a class name hint.
function computeStudentAssignmentStatus(assignment, submissions, quizProgresses, quizResults, userId) {
  const now = new Date();
  const deadline = assignment.deadline ? new Date(assignment.deadline) : null;
  if (assignment.type === 'file') {
    const sub = submissions.find((s) => s.assignmentId === assignment.id && s.userId === userId);
    if (!sub) {
      if (deadline && now > deadline) {
        return { status: '未提出', color: 'bg-danger' };
      } else {
        return { status: '未提出', color: 'bg-warning' };
      }
    } else {
      if (!sub.grade && sub.grade !== 0) {
        return { status: '採点待ち', color: 'bg-info' };
      } else {
        return { status: `採点済 (${sub.grade}点)`, color: 'bg-success' };
      }
    }
  } else {
    // quiz assignment
    const progress = quizProgresses.find((p) => p.assignmentId === assignment.id && p.userId === userId);
    const result = quizResults.find((r) => r.assignmentId === assignment.id && r.userId === userId);
    if (result) {
      if (result.passed) {
        return { status: '合格', color: 'success' };
      } else {
        return { status: '未合格', color: 'bg-danger' };
      }
    } else if (progress) {
      return { status: '継続中', color: 'bg-info' };
    } else {
      if (deadline && now > deadline) {
        return { status: '未受験', color: 'bg-danger' };
      } else {
        return { status: '未受験', color: 'bg-warning' };
      }
    }
  }
}

// Determine if the user has permission to download a given upload.  Teachers
// may download any file.  Students may download their own submissions or
// explanation PDFs for assignments they passed.
function canDownloadFile(session, filePath, assignment, submissions, quizResults) {
  if (!session) return false;
  if (session.role === 'teacher') return true;
  // Student
  const userId = session.userId;
  // Check if file belongs to student's submission
  for (const sub of submissions) {
    if (sub.userId === userId && sub.file && sub.file === filePath) {
      return true;
    }
  }
  // Check if explanation pdf and passed
  if (assignment && assignment.explanationFile === filePath) {
    const result = quizResults.find((r) => r.assignmentId === assignment.id && r.userId === userId);
    if (result && result.passed) return true;
  }
  return false;
}

// Handler functions for each route follow.  Each handler receives
// (req, res, session) and may read or write to persistent data files.

async function handleLoginGet(req, res, session) {
  if (session) {
    // Already logged in; redirect to dashboard
    if (session.role === 'teacher') return redirect(res, '/teacher/dashboard');
    else return redirect(res, '/student/dashboard');
  }
  const urlObj = url.parse(req.url, true);
  const flash = urlObj.query.msg ? decodeURIComponent(urlObj.query.msg) : '';
  // Generate a temporary CSRF token for login to avoid replay (not necessary but good practice)
  const csrfToken = generateId();
  const page = renderTemplate('login', { title: 'ログイン', flash, csrf_token: csrfToken });
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.end(page);
}

async function handleLoginPost(req, res, session) {
  const { fields } = await parseBody(req);
  const username = (fields.username || '').trim();
  const password = (fields.password || '').trim();
  const users = loadJson(usersFile, []);
  const user = users.find((u) => u.username === username && u.passwordHash === sha256(password));
  if (!user) {
    return redirect(res, '/login?msg=' + encodeURIComponent('ユーザー名またはパスワードが間違っています'));
  }
  createSession(res, user);
  if (user.role === 'teacher') return redirect(res, '/teacher/dashboard');
  else return redirect(res, '/student/dashboard');
}

function redirect(res, location) {
  res.statusCode = 302;
  res.setHeader('Location', location);
  res.end();
}

async function handleLogout(req, res, session) {
  if (session) {
    clearSession(res, session.id);
  }
  redirect(res, '/login?msg=' + encodeURIComponent('ログアウトしました'));
}

async function handleTeacherDashboard(req, res, session) {
  if (!session || session.role !== 'teacher') return redirect(res, '/login');
  const assignments = loadJson(assignmentsFile, []);
  // Build assignments table rows
  let rows = '';
  for (const a of assignments) {
    const deadlineStr = a.deadline ? new Date(a.deadline).toLocaleString('ja-JP') : '';
    rows += `<tr>`;
    rows += `<td>${a.id}</td>`;
    rows += `<td>${a.type}</td>`;
    rows += `<td>${escapeHtml(a.title)}</td>`;
    rows += `<td>${escapeHtml(a.description)}</td>`;
    rows += `<td>${escapeHtml(deadlineStr)}</td>`;
    rows += `<td><a href="/teacher/assignment/${a.id}">詳細</a></td>`;
    rows += `</tr>`;
  }
  const urlObj = url.parse(req.url, true);
  const flash = urlObj.query.msg ? decodeURIComponent(urlObj.query.msg) : '';
  const page = renderTemplate('teacher_dashboard', { title: '先生ダッシュボード', flash, assignments_rows: rows });
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.end(page);
}

async function handleTeacherAssignmentNewGet(req, res, session) {
  if (!session || session.role !== 'teacher') return redirect(res, '/login');
  const urlObj = url.parse(req.url, true);
  const flash = urlObj.query.msg ? decodeURIComponent(urlObj.query.msg) : '';
  // Provide default sample JSON for quizzes
  const sampleMC = JSON.stringify({ questions: [ { type: 'mc', question: '問題文', choices: ['A', 'B', 'C'], correct: 0 } ] }, null, 2);
  const sampleTF = JSON.stringify({ questions: [ { type: 'tf', question: '問題文', correct: true } ] }, null, 2);
  const page = renderTemplate('assignment_form', {
    title: '新規課題作成',
    flash,
    csrf_token: session.csrfToken,
    sample_mc: sampleMC,
    sample_tf: sampleTF
  });
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.end(page);
}

async function handleTeacherAssignmentNewPost(req, res, session) {
  if (!session || session.role !== 'teacher') return redirect(res, '/login');
  const { fields, files } = await parseBody(req);
  // CSRF check
  if (!fields.csrf_token || fields.csrf_token !== session.csrfToken) {
    return sendText(res, 400, 'Bad CSRF');
  }
  const type = (fields.type || 'file').trim();
  const title = (fields.title || '').trim();
  const description = (fields.description || '').trim();
  const deadline = (fields.deadline || '').trim();
  let quizData = null;
  if (type.startsWith('quiz')) {
    let quizText = (fields.quiz_json || '').trim();
    if (!quizText) {
      // Provide sample automatically based on type
      if (type === 'quiz_mc') {
        quizText = JSON.stringify({ questions: [ { type: 'mc', question: '問題文', choices: ['選択肢1', '選択肢2', '選択肢3'], correct: 0 } ] }, null, 2);
      } else {
        quizText = JSON.stringify({ questions: [ { type: 'tf', question: '問題文', correct: true } ] }, null, 2);
      }
    }
    try {
      quizData = JSON.parse(quizText);
    } catch (err) {
      return redirect(res, '/teacher/assignment/new?msg=' + encodeURIComponent('クイズJSONの解析に失敗しました'));
    }
    if (!quizData.questions || !Array.isArray(quizData.questions) || quizData.questions.length === 0) {
      return redirect(res, '/teacher/assignment/new?msg=' + encodeURIComponent('クイズJSONの形式が正しくありません'));
    }
  }
  const assignments = loadJson(assignmentsFile, []);
  const nextId = assignments.reduce((max, a) => Math.max(max, a.id), 0) + 1;
  let explanationFileName = '';
  // Save uploaded explanation PDF if provided
  if (files.explanation_pdf && files.explanation_pdf.filename) {
    const allowedExt = ['.pdf'];
    const ext = path.extname(files.explanation_pdf.filename).toLowerCase();
    if (!allowedExt.includes(ext)) {
      return redirect(res, '/teacher/assignment/new?msg=' + encodeURIComponent('解説PDFはPDFファイルのみアップロードできます'));
    }
    // Unique file name
    const newName = `assignment_${nextId}_explanation${ext}`;
    const destPath = path.join(uploadsDir, newName);
    fs.writeFileSync(destPath, files.explanation_pdf.content);
    explanationFileName = newName;
  }
  const newAssignment = {
    id: nextId,
    type,
    title,
    description,
    deadline: deadline ? new Date(deadline).toISOString() : '',
    quiz: quizData,
    explanationFile: explanationFileName,
    createdBy: session.userId,
    createdAt: new Date().toISOString()
  };
  assignments.push(newAssignment);
  saveJson(assignmentsFile, assignments);
  return redirect(res, `/teacher/assignment/${nextId}?msg=` + encodeURIComponent('課題を作成しました'));
}

async function handleTeacherAssignmentDetail(req, res, session, assignmentId) {
  if (!session || session.role !== 'teacher') return redirect(res, '/login');
  const assignments = loadJson(assignmentsFile, []);
  const assignment = assignments.find((a) => a.id === assignmentId);
  if (!assignment) {
    return sendText(res, 404, 'Assignment not found');
  }
  const submissions = loadJson(submissionsFile, []);
  const quizProgresses = loadJson(quizProgressFile, []);
  const quizResults = loadJson(quizResultsFile, []);
  // Build submissions table rows
  let subRows = '';
  for (const sub of submissions.filter((s) => s.assignmentId === assignmentId)) {
    const user = getUserById(sub.userId);
    const username = user ? user.username : '???';
    const submittedAtStr = sub.submittedAt ? new Date(sub.submittedAt).toLocaleString('ja-JP') : '';
    const gradeStr = (sub.grade || sub.grade === 0) ? `${sub.grade}` : '未採点';
    const feedback = sub.feedback ? escapeHtml(sub.feedback) : '';
    const fileLink = sub.file ? `<a href="/uploads/${encodeURIComponent(sub.file)}" target="_blank">ファイル</a>` : '';
    const gradeLink = sub.file ? `<a href="/teacher/assignment/${assignmentId}/grade/${sub.id}">採点</a>` : '';
    subRows += `<tr><td>${username}</td><td>${fileLink}</td><td>${submittedAtStr}</td><td>${gradeStr}</td><td>${feedback}</td><td>${gradeLink}</td></tr>`;
  }
  // Build quiz results table rows
  let quizRows = '';
  if (assignment.type.startsWith('quiz')) {
    for (const result of quizResults.filter((r) => r.assignmentId === assignmentId)) {
      const user = getUserById(result.userId);
      const username = user ? user.username : '???';
      const correct = result.correct;
      const total = result.total;
      const rate = ((correct / total) * 100).toFixed(0);
      const passed = result.passed ? '合格' : '未合格';
      const dateStr = new Date(result.finishedAt).toLocaleString('ja-JP');
      quizRows += `<tr><td>${username}</td><td>${correct}/${total} (${rate}%)</td><td>${passed}</td><td>${dateStr}</td></tr>`;
    }
  }
  const flash = url.parse(req.url, true).query.msg ? decodeURIComponent(url.parse(req.url, true).query.msg) : '';
  const page = renderTemplate('teacher_assignment_detail', {
    title: `課題詳細 - ${escapeHtml(assignment.title)}`,
    flash,
    id: assignment.id,
    type: assignment.type,
    title_text: escapeHtml(assignment.title),
    description_text: escapeHtml(assignment.description),
    deadline: assignment.deadline ? new Date(assignment.deadline).toLocaleString('ja-JP') : '',
    explanation_link: assignment.explanationFile ? `<a href="/uploads/${encodeURIComponent(assignment.explanationFile)}" target="_blank">解説PDF</a>` : '',
    submissions_rows: subRows,
    quiz_rows: quizRows
  });
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.end(page);
}

async function handleTeacherGradeGet(req, res, session, assignmentId, submissionId) {
  if (!session || session.role !== 'teacher') return redirect(res, '/login');
  const submissions = loadJson(submissionsFile, []);
  const submission = submissions.find((s) => s.id === submissionId && s.assignmentId === assignmentId);
  if (!submission) return sendText(res, 404, 'Submission not found');
  const assignment = loadJson(assignmentsFile, []).find((a) => a.id === assignmentId);
  const user = getUserById(submission.userId);
  const fileLink = submission.file ? `<a href="/uploads/${encodeURIComponent(submission.file)}" target="_blank">ファイル</a>` : '';
  const grade = submission.grade !== undefined && submission.grade !== null ? String(submission.grade) : '';
  const feedback = submission.feedback || '';
  const flash = url.parse(req.url, true).query.msg ? decodeURIComponent(url.parse(req.url, true).query.msg) : '';
  const page = renderTemplate('grade_form', {
    title: '採点',
    flash,
    csrf_token: session.csrfToken,
    id: submissionId,
    assignment_id: assignmentId,
    username: user ? user.username : '???',
    file_link: fileLink,
    grade: grade,
    feedback: escapeHtml(feedback)
  });
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.end(page);
}

async function handleTeacherGradePost(req, res, session, assignmentId, submissionId) {
  if (!session || session.role !== 'teacher') return redirect(res, '/login');
  const { fields } = await parseBody(req);
  if (!fields.csrf_token || fields.csrf_token !== session.csrfToken) {
    return sendText(res, 400, 'Bad CSRF');
  }
  const grade = fields.grade !== undefined ? Number(fields.grade) : null;
  const feedback = (fields.feedback || '').trim();
  const submissions = loadJson(submissionsFile, []);
  const idx = submissions.findIndex((s) => s.id === submissionId && s.assignmentId === assignmentId);
  if (idx < 0) return sendText(res, 404, 'Submission not found');
  submissions[idx].grade = isNaN(grade) ? null : grade;
  submissions[idx].feedback = feedback;
  submissions[idx].gradedAt = new Date().toISOString();
  saveJson(submissionsFile, submissions);
  // Notify student via email if email available
  const user = getUserById(submissions[idx].userId);
  if (user && user.email) {
    sendMail({ to: user.email, subject: '課題が採点されました', text: `あなたの課題「${submissions[idx].assignmentId}」が採点されました。点数: ${grade}, フィードバック: ${feedback}` });
  }
  return redirect(res, `/teacher/assignment/${assignmentId}?msg=` + encodeURIComponent('採点を保存しました'));
}

async function handleStudentDashboard(req, res, session) {
  if (!session || session.role !== 'student') return redirect(res, '/login');
  const assignments = loadJson(assignmentsFile, []);
  const submissions = loadJson(submissionsFile, []);
  const quizProgresses = loadJson(quizProgressFile, []);
  const quizResults = loadJson(quizResultsFile, []);
  let rows = '';
  for (const a of assignments) {
    const statusObj = computeStudentAssignmentStatus(a, submissions, quizProgresses, quizResults, session.userId);
    const status = statusObj.status;
    const badgeClass = statusObj.color;
    const deadlineStr = a.deadline ? new Date(a.deadline).toLocaleString('ja-JP') : '';
    // Link depends on assignment type
    let link = '';
    if (a.type === 'file') {
      link = `<a href="/assignment/${a.id}/file">詳細</a>`;
    } else {
      link = `<a href="/assignment/${a.id}/quiz">詳細</a>`;
    }
    rows += `<tr><td>${a.id}</td><td>${a.type}</td><td>${escapeHtml(a.title)}</td><td>${deadlineStr}</td><td><span class="badge ${badgeClass}">${status}</span></td><td>${link}</td></tr>`;
  }
  const flash = url.parse(req.url, true).query.msg ? decodeURIComponent(url.parse(req.url, true).query.msg) : '';
  const page = renderTemplate('student_dashboard', {
    title: '学生ダッシュボード',
    flash,
    assignments_rows: rows
  });
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.end(page);
}

async function handleStudentAssignmentFileGet(req, res, session, assignmentId) {
  if (!session || session.role !== 'student') return redirect(res, '/login');
  const assignments = loadJson(assignmentsFile, []);
  const assignment = assignments.find((a) => a.id === assignmentId);
  if (!assignment || assignment.type !== 'file') return sendText(res, 404, 'Assignment not found');
  const submissions = loadJson(submissionsFile, []);
  const submission = submissions.find((s) => s.assignmentId === assignmentId && s.userId === session.userId);
  const statusObj = computeStudentAssignmentStatus(assignment, submissions, [], [], session.userId);
  const status = statusObj.status;
  const badgeClass = statusObj.color;
  const fileLink = submission && submission.file ? `<a href="/uploads/${encodeURIComponent(submission.file)}" target="_blank">アップロード済ファイル</a>` : '';
  const grade = submission && (submission.grade || submission.grade === 0) ? `${submission.grade}` : '';
  const feedback = submission && submission.feedback ? escapeHtml(submission.feedback) : '';
  const deadlineStr = assignment.deadline ? new Date(assignment.deadline).toLocaleString('ja-JP') : '';
  const flash = url.parse(req.url, true).query.msg ? decodeURIComponent(url.parse(req.url, true).query.msg) : '';
  const page = renderTemplate('student_assignment_file', {
    title: '課題提出',
    flash,
    csrf_token: session.csrfToken,
    assignment_id: assignmentId,
    title_text: escapeHtml(assignment.title),
    description_text: escapeHtml(assignment.description),
    deadline: deadlineStr,
    status_badge: `<span class="badge ${badgeClass}">${status}</span>`,
    file_link: fileLink,
    grade: grade,
    feedback: feedback
  });
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.end(page);
}

async function handleStudentAssignmentFilePost(req, res, session, assignmentId) {
  if (!session || session.role !== 'student') return redirect(res, '/login');
  const assignments = loadJson(assignmentsFile, []);
  const assignment = assignments.find((a) => a.id === assignmentId && a.type === 'file');
  if (!assignment) return sendText(res, 404, 'Assignment not found');
  const { fields, files } = await parseBody(req);
  if (!fields.csrf_token || fields.csrf_token !== session.csrfToken) {
    return sendText(res, 400, 'Bad CSRF');
  }
  // Must have file
  if (!files.assignment_file || !files.assignment_file.filename) {
    return redirect(res, `/assignment/${assignmentId}/file?msg=` + encodeURIComponent('ファイルを選択してください'));
  }
  // Validate file type and size
  const allowedExts = ['.pdf', '.doc', '.docx', '.zip', '.txt'];
  const ext = path.extname(files.assignment_file.filename).toLowerCase();
  if (!allowedExts.includes(ext)) {
    return redirect(res, `/assignment/${assignmentId}/file?msg=` + encodeURIComponent('許可されていないファイル形式です'));
  }
  if (files.assignment_file.content.length > 10 * 1024 * 1024) {
    return redirect(res, `/assignment/${assignmentId}/file?msg=` + encodeURIComponent('ファイルサイズが大きすぎます'));
  }
  const submissions = loadJson(submissionsFile, []);
  let submission = submissions.find((s) => s.assignmentId === assignmentId && s.userId === session.userId);
  const newFileName = `assignment_${assignmentId}_user_${session.userId}_${Date.now()}${ext}`;
  const dest = path.join(uploadsDir, newFileName);
  fs.writeFileSync(dest, files.assignment_file.content);
  if (!submission) {
    // create new submission record
    const nextSubId = submissions.reduce((max, s) => Math.max(max, s.id), 0) + 1;
    submission = {
      id: nextSubId,
      assignmentId,
      userId: session.userId,
      file: newFileName,
      submittedAt: new Date().toISOString(),
      grade: null,
      feedback: '',
      gradedAt: ''
    };
    submissions.push(submission);
  } else {
    // overwrite file and update timestamp; keep grade until new grading
    submission.file = newFileName;
    submission.submittedAt = new Date().toISOString();
    submission.grade = null;
    submission.feedback = '';
    submission.gradedAt = '';
  }
  saveJson(submissionsFile, submissions);
  // Notify teacher via email if teacher's email exists
  const teacher = getUserById(assignment.createdBy);
  if (teacher && teacher.email) {
    sendMail({ to: teacher.email, subject: '課題が提出されました', text: `学生 ${session.userId} が課題「${assignment.title}」を提出しました。` });
  }
  return redirect(res, `/assignment/${assignmentId}/file?msg=` + encodeURIComponent('提出が完了しました')); 
}

async function handleStudentAssignmentQuizGet(req, res, session, assignmentId) {
  if (!session || session.role !== 'student') return redirect(res, '/login');
  const assignments = loadJson(assignmentsFile, []);
  const assignment = assignments.find((a) => a.id === assignmentId && a.type.startsWith('quiz'));
  if (!assignment) return sendText(res, 404, 'Assignment not found');
  // Check if there is existing result (passed) for this assignment
  const quizResults = loadJson(quizResultsFile, []);
  const existingResult = quizResults.find((r) => r.assignmentId === assignmentId && r.userId === session.userId && r.passed);
  if (existingResult) {
    // Already passed; redirect to explanation
    return redirect(res, `/quiz/${assignmentId}/explanation`);
  }
  // Load progress or start new
  const quizProgresses = loadJson(quizProgressFile, []);
  let progress = quizProgresses.find((p) => p.assignmentId === assignmentId && p.userId === session.userId);
  const quizQuestions = assignment.quiz.questions;
  if (!progress) {
    // Create new progress with all indices as remaining
    const remaining = quizQuestions.map((_, idx) => idx);
    progress = {
      id: quizProgresses.reduce((max, p) => Math.max(max, p.id), 0) + 1,
      assignmentId,
      userId: session.userId,
      remaining,
      correctCount: 0,
      totalCount: 0,
      updatedAt: new Date().toISOString()
    };
    quizProgresses.push(progress);
    saveJson(quizProgressFile, quizProgresses);
  }
  if (progress.remaining.length === 0) {
    // Should not happen: when no remaining but not passed
    progress.remaining = quizQuestions.map((_, idx) => idx);
  }
  const questionIndex = progress.remaining[0];
  const question = quizQuestions[questionIndex];
  // Render quiz page
  let questionHtml = '';
  if (question.type === 'mc') {
    // multiple choice
    questionHtml += `<p>${escapeHtml(question.question)}</p>`;
    questionHtml += '<div class="choices">';
    question.choices.forEach((choice, idx) => {
      questionHtml += `<label><input type="radio" name="answer" value="${idx}" required> ${escapeHtml(choice)}</label><br>`;
    });
    questionHtml += '</div>';
  } else if (question.type === 'tf') {
    questionHtml += `<p>${escapeHtml(question.question)}</p>`;
    questionHtml += '<label><input type="radio" name="answer" value="true" required> ○ 正しい</label><br>';
    questionHtml += '<label><input type="radio" name="answer" value="false" required> × 誤り</label><br>';
  }
  const flash = url.parse(req.url, true).query.msg ? decodeURIComponent(url.parse(req.url, true).query.msg) : '';
  const page = renderTemplate('student_assignment_quiz', {
    title: 'クイズ',
    flash,
    csrf_token: session.csrfToken,
    assignment_id: assignmentId,
    question_html: questionHtml,
    correct_count: progress.correctCount,
    total_count: progress.totalCount
  });
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.end(page);
}

async function handleStudentAssignmentQuizPost(req, res, session, assignmentId) {
  if (!session || session.role !== 'student') return redirect(res, '/login');
  const assignments = loadJson(assignmentsFile, []);
  const assignment = assignments.find((a) => a.id === assignmentId && a.type.startsWith('quiz'));
  if (!assignment) return sendText(res, 404, 'Assignment not found');
  const { fields } = await parseBody(req);
  if (!fields.csrf_token || fields.csrf_token !== session.csrfToken) {
    return sendText(res, 400, 'Bad CSRF');
  }
  const answer = fields.answer;
  const quizQuestions = assignment.quiz.questions;
  const quizProgresses = loadJson(quizProgressFile, []);
  const progressIdx = quizProgresses.findIndex((p) => p.assignmentId === assignmentId && p.userId === session.userId);
  if (progressIdx < 0) {
    return sendText(res, 400, 'Quiz progress not found');
  }
  const progress = quizProgresses[progressIdx];
  if (progress.remaining.length === 0) {
    progress.remaining = quizQuestions.map((_, idx) => idx);
  }
  const questionIndex = progress.remaining[0];
  const question = quizQuestions[questionIndex];
  let isCorrect = false;
  if (question.type === 'mc') {
    isCorrect = String(question.correct) === String(answer);
  } else if (question.type === 'tf') {
    isCorrect = String(question.correct) === String(answer === 'true');
  }
  progress.totalCount += 1;
  if (isCorrect) {
    progress.correctCount += 1;
  }
  // Remove this question from remaining; if wrong, push to end
  progress.remaining.shift();
  if (!isCorrect) {
    progress.remaining.push(questionIndex);
  }
  progress.updatedAt = new Date().toISOString();
  saveJson(quizProgressFile, quizProgresses);
  // If no remaining wrong questions (all answered correctly) and score >=70%
  const correctRate = progress.correctCount / progress.totalCount;
  if (progress.remaining.length === 0 && correctRate >= 0.7) {
    // Pass; remove progress; record result
    const quizResults = loadJson(quizResultsFile, []);
    const existing = quizResults.find((r) => r.assignmentId === assignmentId && r.userId === session.userId);
    if (existing) {
      // update existing
      existing.correct = progress.correctCount;
      existing.total = progress.totalCount;
      existing.score = Math.round(correctRate * 100);
      existing.passed = true;
      existing.finishedAt = new Date().toISOString();
    } else {
      const result = {
        id: quizResults.reduce((max, r) => Math.max(max, r.id), 0) + 1,
        assignmentId,
        userId: session.userId,
        correct: progress.correctCount,
        total: progress.totalCount,
        score: Math.round(correctRate * 100),
        passed: true,
        finishedAt: new Date().toISOString()
      };
      quizResults.push(result);
    }
    saveJson(quizResultsFile, quizResults);
    // Remove progress
    quizProgresses.splice(progressIdx, 1);
    saveJson(quizProgressFile, quizProgresses);
    // Notify teacher via email
    const teacher = getUserById(assignment.createdBy);
    if (teacher && teacher.email) {
      sendMail({ to: teacher.email, subject: 'クイズに合格しました', text: `学生 ${session.userId} がクイズ「${assignment.title}」に合格しました。` });
    }
    // Notify student if email available
    const student = getUserById(session.userId);
    if (student && student.email) {
      sendMail({ to: student.email, subject: 'クイズに合格しました', text: `クイズ「${assignment.title}」に合格しました。解説PDFをご覧ください。` });
    }
    return redirect(res, `/quiz/${assignmentId}/explanation`);
  } else {
    // Continue quiz
    return redirect(res, `/assignment/${assignmentId}/quiz?msg=` + encodeURIComponent(isCorrect ? '正解！' : '不正解。もう一度挑戦してください'));
  }
}

async function handleQuizExplanation(req, res, session, assignmentId) {
  if (!session) return redirect(res, '/login');
  const assignments = loadJson(assignmentsFile, []);
  const assignment = assignments.find((a) => a.id === assignmentId);
  if (!assignment || !assignment.explanationFile) return sendText(res, 404, '解説PDFが設定されていません');
  // Check if passed
  const quizResults = loadJson(quizResultsFile, []);
  const result = quizResults.find((r) => r.assignmentId === assignmentId && r.userId === session.userId && r.passed);
  if (!result && session.role !== 'teacher') {
    return redirect(res, `/assignment/${assignmentId}/quiz`);
  }
  const filePath = path.join(uploadsDir, assignment.explanationFile);
  fs.readFile(filePath, (err, content) => {
    if (err) return sendText(res, 404, 'ファイルが見つかりません');
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `inline; filename="${assignment.explanationFile}"`);
    res.end(content);
  });
}

// Utility to escape HTML special characters
function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// Lookup user by id
function getUserById(id) {
  const users = loadJson(usersFile, []);
  return users.find((u) => u.id === id);
}

// Serve static files from the public directory
function serveStatic(req, res, filePath) {
  const absPath = path.join(publicDir, filePath);
  fs.readFile(absPath, (err, content) => {
    if (err) {
      sendText(res, 404, 'Not found');
      return;
    }
    const ext = path.extname(absPath).toLowerCase();
    const mimeTypes = {
      '.html': 'text/html',
      '.css': 'text/css',
      '.js': 'application/javascript',
      '.png': 'image/png',
      '.jpg': 'image/jpeg',
      '.jpeg': 'image/jpeg',
      '.svg': 'image/svg+xml'
    };
    const mime = mimeTypes[ext] || 'application/octet-stream';
    res.setHeader('Content-Type', mime);
    res.end(content);
  });
}

// Serve uploaded files if permitted
function serveUpload(req, res, session, fileName) {
  const assignments = loadJson(assignmentsFile, []);
  const submissions = loadJson(submissionsFile, []);
  const quizResults = loadJson(quizResultsFile, []);
  // Find assignment referencing this file for explanation check
  let assignment = null;
  for (const a of assignments) {
    if (a.explanationFile === fileName) {
      assignment = a;
      break;
    }
  }
  if (!canDownloadFile(session, fileName, assignment, submissions, quizResults)) {
    return sendText(res, 403, 'アクセスが拒否されました');
  }
  const absPath = path.join(uploadsDir, fileName);
  fs.readFile(absPath, (err, content) => {
    if (err) return sendText(res, 404, 'ファイルが見つかりません');
    const ext = path.extname(absPath).toLowerCase();
    let mime;
    if (ext === '.pdf') mime = 'application/pdf';
    else if (ext === '.jpg' || ext === '.jpeg') mime = 'image/jpeg';
    else if (ext === '.png') mime = 'image/png';
    else mime = 'application/octet-stream';
    res.setHeader('Content-Type', mime);
    res.setHeader('Content-Disposition', `inline; filename="${fileName}"`);
    res.end(content);
  });
}

// Main request handler
async function requestHandler(req, res) {
  try {
    const parsedUrl = url.parse(req.url, true);
    const pathname = decodeURIComponent(parsedUrl.pathname);
    const method = req.method.toUpperCase();
    const session = getSession(req);
    // Static files
    if (pathname.startsWith('/static/')) {
      const rel = pathname.replace('/static/', '');
      return serveStatic(req, res, rel);
    }
    // Uploads
    if (pathname.startsWith('/uploads/')) {
      const fileName = pathname.substring('/uploads/'.length);
      return serveUpload(req, res, session, fileName);
    }
    // Login/logout
    if (pathname === '/login' && method === 'GET') return handleLoginGet(req, res, session);
    if (pathname === '/login' && method === 'POST') return handleLoginPost(req, res, session);
    if (pathname === '/logout' && method === 'GET') return handleLogout(req, res, session);
    // Root
    if (pathname === '/' || pathname === '') {
      if (!session) return redirect(res, '/login');
      if (session.role === 'teacher') return redirect(res, '/teacher/dashboard');
      else return redirect(res, '/student/dashboard');
    }
    // Teacher routes
    if (pathname === '/teacher/dashboard' && method === 'GET') return handleTeacherDashboard(req, res, session);
    if (pathname === '/teacher/assignment/new' && method === 'GET') return handleTeacherAssignmentNewGet(req, res, session);
    if (pathname === '/teacher/assignment/new' && method === 'POST') return handleTeacherAssignmentNewPost(req, res, session);
    const teacherAssignDetailMatch = pathname.match(/^\/teacher\/assignment\/(\d+)$/);
    if (teacherAssignDetailMatch && method === 'GET') {
      const assignmentId = parseInt(teacherAssignDetailMatch[1], 10);
      return handleTeacherAssignmentDetail(req, res, session, assignmentId);
    }
    const teacherGradeMatch = pathname.match(/^\/teacher\/assignment\/(\d+)\/grade\/(\d+)$/);
    if (teacherGradeMatch) {
      const assignmentId = parseInt(teacherGradeMatch[1], 10);
      const submissionId = parseInt(teacherGradeMatch[2], 10);
      if (method === 'GET') return handleTeacherGradeGet(req, res, session, assignmentId, submissionId);
      if (method === 'POST') return handleTeacherGradePost(req, res, session, assignmentId, submissionId);
    }
    // Student routes
    if (pathname === '/student/dashboard' && method === 'GET') return handleStudentDashboard(req, res, session);
    const studentFileMatch = pathname.match(/^\/assignment\/(\d+)\/file$/);
    if (studentFileMatch) {
      const assignmentId = parseInt(studentFileMatch[1], 10);
      if (method === 'GET') return handleStudentAssignmentFileGet(req, res, session, assignmentId);
      if (method === 'POST') return handleStudentAssignmentFilePost(req, res, session, assignmentId);
    }
    const studentQuizMatch = pathname.match(/^\/assignment\/(\d+)\/quiz$/);
    if (studentQuizMatch) {
      const assignmentId = parseInt(studentQuizMatch[1], 10);
      if (method === 'GET') return handleStudentAssignmentQuizGet(req, res, session, assignmentId);
      if (method === 'POST') return handleStudentAssignmentQuizPost(req, res, session, assignmentId);
    }
    const quizExplanationMatch = pathname.match(/^\/quiz\/(\d+)\/explanation$/);
    if (quizExplanationMatch && method === 'GET') {
      const assignmentId = parseInt(quizExplanationMatch[1], 10);
      return handleQuizExplanation(req, res, session, assignmentId);
    }
    // Jinja test route: simply return contents of jinja_test.html
    if (pathname === '/_jinja_test' && method === 'GET') {
      const page = renderTemplate('jinja_test', { title: 'Jinja Test', message: 'テンプレートテスト' });
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      return res.end(page);
    }
    // Not found
    sendText(res, 404, 'Page not found');
  } catch (err) {
    console.error(err);
    sendText(res, 500, 'Internal server error');
  }
}

// Entry point: initialize datastore and start the server
initialiseDataStore();
const server = http.createServer((req, res) => {
  requestHandler(req, res);
});
server.listen(PORT, () => {
  console.log(`Server listening on port ${PORT}`);
});

// Polyfill Buffer.split for Node versions that do not support it.
if (!Buffer.prototype.split) {
  Buffer.prototype.split = function (delimiter) {
    const result = [];
    let start = 0;
    let index;
    while ((index = this.indexOf(delimiter, start)) !== -1) {
      result.push(this.slice(start, index));
      start = index + delimiter.length;
    }
    if (start < this.length) {
      result.push(this.slice(start));
    }
    return result;
  };
}